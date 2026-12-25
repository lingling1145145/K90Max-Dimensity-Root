// K90 Max（MTK 6.12.69）KernelSU 模块加载器 + 符号补丁 + 诊断
// 用法: ksuload <slide|slide文件> [ko1 ko2 ...]
//   slide 可给十六进制数，也可给 <marker>.slide 文件；给 "-" 则去 /proc/kallsyms 找 _text
//   ko 可给多个，按顺序试；不给则默认 /data/local/tmp/ksu.ko
//
// 为什么要自己打符号：GKI 内核只导出 KMI 白名单里的符号，而 KernelSU LKM 的 .symtab 里有
// 200+ 个 UND 符号（selinux/内部函数）根本不在导出表里，直接 finit_module 会被
// "Unknown symbol" 拒掉 → errno=2 (ENOENT)。做法与 JANUS-KSU 1.0.11 的
// load_kernelsu_module 一致：把每个 UND 符号的 st_shndx 改成 SHN_ABS(0xfff1)、
// st_value 写成「内核链接期地址 + KASLR slide」，加载器就不再去 ksymtab 查了。
//
// 另外两项照抄 JANUS 的做法（实测在 K90 Max 上有效）：
//   - 打完补丁的镜像写进 memfd，再对 memfd 调 finit_module（不落盘也能加载）；
//   - 诊断读 /dev/kmsg 前先 lseek(fd, 0, SEEK_END)，之后读到的才是本次加载产生的记录
//     （open 后直接 read 会从环形缓冲区最旧的记录读起，全是一堆开机日志）。
#define _GNU_SOURCE
#include <elf.h>
#include <dirent.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "ksu_syms.h"

#define LIVE_KO "/data/local/tmp/ksu_live.ko"
#define LINK_BASE 0xffffffc080000000ULL
#define MAX_KO 4

static const char *g_default_ko[MAX_KO] = {
	"/data/local/tmp/ksu.ko",
	NULL,
};

static unsigned long long g_slide;
static const char *g_slide_src = "none";

/* 输出同时镜像到 K90_LOG 指定的文件（O_SYNC 打开）：内核 panic 重启后还能看到
 * 崩之前最后打到哪一行。stdout 本身在 root 通道里是 popen 缓冲的，崩了就全丢。 */
static FILE *g_log;

static void say(const char *fmt, ...)
{
	va_list ap;
	char buf[4096];
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0)
		return;
	fputs(buf, stdout);
	fflush(stdout);
	if (g_log != NULL) {
		fputs(buf, g_log);
		fflush(g_log);
	}
}

static unsigned long long read_caps(void)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[256];
	unsigned long long caps = 0;

	if (f == NULL)
		return 0;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (strncmp(line, "CapEff:", 7) == 0) {
			caps = strtoull(line + 7, NULL, 16);
			break;
		}
	}
	fclose(f);
	return caps;
}

static void read_one(const char *path, const char *tag)
{
	char buf[256] = {0};
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0) {
		say("%s=<open errno=%d>\n", tag, errno);
		return;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) {
		say("%s=<空>\n", tag);
		return;
	}
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = 0;
	say("%s=%s\n", tag, buf);
}

static int module_present(const char *name)
{
	FILE *f = fopen("/proc/modules", "r");
	char line[512];
	int found = 0;

	if (f == NULL)
		return 0;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (strncmp(line, name, strlen(name)) == 0 && line[strlen(name)] == ' ') {
			found = 1;
			break;
		}
	}
	fclose(f);
	return found;
}

static unsigned char *slurp(const char *path, size_t *out_len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	struct stat st;
	unsigned char *buf;
	size_t got = 0;

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) != 0 || st.st_size <= 0) {
		close(fd);
		return NULL;
	}
	buf = malloc((size_t)st.st_size);
	if (buf == NULL) {
		close(fd);
		return NULL;
	}
	while (got < (size_t)st.st_size) {
		ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);

		if (n <= 0)
			break;
		got += (size_t)n;
	}
	close(fd);
	if (got == 0) {
		free(buf);
		return NULL;
	}
	*out_len = got;
	return buf;
}

/* ---------- slide ---------- */

static int is_hex_token(const char *s)
{
	size_t i, n = strlen(s);

	if (n == 0 || n > 16)
		return 0;
	if (n > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
		s += 2, n -= 2;
	for (i = 0; i < n; i++) {
		char c = s[i];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
		      (c >= 'A' && c <= 'F')))
			return 0;
	}
	return 1;
}

static int slide_valid(unsigned long long v)
{
	return (v & 0x1fffffULL) == 0 && v < 0x4000000000ULL;
}

static unsigned long long kallsyms_lookup_text(const char *want, int *hit)
{
	FILE *f = fopen("/proc/kallsyms", "r");
	char line[512];

	*hit = 0;
	if (f == NULL)
		return 0;
	while (fgets(line, sizeof(line), f) != NULL) {
		unsigned long long addr;
		char type[8], name[256];

		if (sscanf(line, "%llx %7s %255s", &addr, type, name) == 3 &&
		    strcmp(name, want) == 0) {
			fclose(f);
			*hit = 1;
			return addr;
		}
	}
	fclose(f);
	return 0;
}

/* kptr_restrict 默认 2 → /proc/kallsyms 全是 0、/sys/module/<m>/sections 也读不到。
 * 我们是 uid 0，把它写成 0 就能直接读内核自己的 _text（最权威的 slide 来源）。 */
static void lower_kptr(void)
{
	char buf[32] = {0};
	int fd = open("/proc/sys/kernel/kptr_restrict", O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		say("KPTR_RESTRICT=<open errno=%d>\n", errno);
		return;
	}
	if (read(fd, buf, sizeof(buf) - 1) <= 0)
		buf[0] = 0;
	close(fd);
	{
		char *p = buf;
		while (*p == ' ' || *p == '\t')
			p++;
		say("KPTR_RESTRICT=%s", *p ? p : "<空>\n");
		if (*p && *p != '0' && *p != '\n') {
			int w = open("/proc/sys/kernel/kptr_restrict",
				     O_WRONLY | O_CLOEXEC);
			if (w >= 0) {
				ssize_t n = write(w, "0", 1);
				say("KPTR_RESTRICT_SET rc=%zd errno=%d\n", n, errno);
				close(w);
			} else {
				say("KPTR_RESTRICT_SET open errno=%d\n", errno);
			}
		}
	}
}

static void resolve_slide(const char *arg)
{
	unsigned long long file_v = 0;
	int have_file = 0, forced = 0;
	int hit = 0;
	unsigned long long a = 0, ks = 0;
	int have_ks = 0;

	if (arg != NULL && arg[0] != 0 && strcmp(arg, "-") != 0) {
		if (is_hex_token(arg)) {
			unsigned long long v = strtoull(arg, NULL, 16);

			if (slide_valid(v)) {
				file_v = v;
				have_file = 1;
				forced = 1;
			}
		} else {
			size_t n = 0;
			unsigned char *buf = slurp(arg, &n);

			if (buf != NULL) {
				unsigned long long v = strtoull((char *)buf, NULL, 16);

				free(buf);
				if (slide_valid(v)) {
					file_v = v;
					have_file = 1;
				} else {
					say("SLIDE_FILE_BAD raw=0x%llx\n", v);
				}
			} else {
				say("SLIDE_FILE=<打不开 %s errno=%d>\n", arg, errno);
			}
		}
	}

	lower_kptr();
	a = kallsyms_lookup_text("_text", &hit);
	if (!hit)
		a = kallsyms_lookup_text("_stext", &hit);
	if (hit && a >= LINK_BASE && slide_valid(a - LINK_BASE)) {
		ks = a - LINK_BASE;
		have_ks = 1;
	}

	if (have_file)
		say("SLIDE_FILE=0x%llx\n", file_v);
	if (have_ks)
		say("SLIDE_KALLSYMS=0x%llx (_text=0x%llx)\n", ks, a);
	else if (hit && a != 0)
		say("SLIDE_WARN kallsyms _text=0x%llx 不在预期范围内\n", a);
	else
		say("SLIDE_WARN 读不到 kallsyms _text\n");
	if (have_file && have_ks)
		say("SLIDE_MATCH=%d\n", file_v == ks ? 1 : 0);

	if (forced) {
		g_slide = file_v;
		g_slide_src = "arg";
		return;
	}
	if (have_ks) {
		g_slide = ks;
		g_slide_src = "kallsyms";
		return;
	}
	if (have_file) {
		g_slide = file_v;
		g_slide_src = "file";
		return;
	}
	say("SLIDE_WARN 既没有可用的 slide 文件也读不到 kallsyms\n");
}

/* 开机日志里内核自己会打 "Kernel Offset: 0x... from 0x..." 和
 * "N pages in range for non-PLT usage" —— 顺手抓出来，和 slide 对一下。 */
static void boot_offset_hint(void)
{
	int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	char buf[1024];
	int i, shown = 0;

	if (fd < 0) {
		say("BOOT> <open /dev/kmsg errno=%d>\n", errno);
		return;
	}
	for (i = 0; i < 200000; i++) {
		ssize_t r = read(fd, buf, sizeof(buf) - 1);

		if (r <= 0)
			break;
		buf[r] = 0;
		{
			char *semi = strchr(buf, ';');
			char *msg = semi ? semi + 1 : buf;

			if (strstr(msg, "Kernel Offset") ||
			    strstr(msg, "pages in range for")) {
				size_t l = strlen(msg);

				while (l > 0 && (msg[l - 1] == '\n' ||
						 msg[l - 1] == '\r'))
					msg[--l] = 0;
				say("BOOT> %s\n", msg);
				if (++shown >= 4)
					break;
			}
		}
	}
	close(fd);
	if (shown == 0)
		say("BOOT> <开机日志里没找到 Kernel Offset / pages in range>\n");
}

/* ---------- ELF 符号补丁 ---------- */

static const struct ksu_sym *find_sym(const char *name)
{
	const struct ksu_sym *p;

	for (p = ksu_syms; p->name != NULL; p++)
		if (strcmp(p->name, name) == 0)
			return p;
	return NULL;
}

static int patch_symbols(unsigned char *img, size_t len, int *patched, int *missing)
{
	Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
	Elf64_Shdr *sh;
	int i;

	*patched = 0;
	*missing = 0;
	if (len < sizeof(*eh) || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_AARCH64) {
		say("KSU_PATCH_ERR 不是 aarch64 ELF64\n");
		return -1;
	}
	if (eh->e_shoff == 0 || eh->e_shnum == 0) {
		say("KSU_PATCH_ERR 没有 section header（.symtab 缺失）\n");
		return -1;
	}
	if (eh->e_shoff + (size_t)eh->e_shnum * sizeof(Elf64_Shdr) > len) {
		say("KSU_PATCH_ERR section header 越界\n");
		return -1;
	}
	sh = (Elf64_Shdr *)(img + eh->e_shoff);
	for (i = 0; i < eh->e_shnum; i++) {
		Elf64_Sym *sym;
		const char *strtab;
		size_t cnt, k;

		if (sh[i].sh_type != SHT_SYMTAB)
			continue;
		if (sh[i].sh_link >= eh->e_shnum)
			continue;
		sym = (Elf64_Sym *)(img + sh[i].sh_offset);
		strtab = (const char *)(img + sh[sh[i].sh_link].sh_offset);
		if (sh[i].sh_offset + sh[i].sh_size > len)
			continue;
		cnt = sh[i].sh_size / sizeof(Elf64_Sym);
		for (k = 0; k < cnt; k++) {
			const char *nm;

			if (sym[k].st_shndx != SHN_UNDEF)
				continue;
			if (sym[k].st_name == 0)
				continue;
			nm = strtab + sym[k].st_name;
			if (nm[0] == 0)
				continue;
			{
				const struct ksu_sym *p = find_sym(nm);

				if (p == NULL) {
					(*missing)++;
					if (*missing <= 8)
						say("KSU_SYMBOL_MISS name=%s\n", nm);
					continue;
				}
				sym[k].st_shndx = SHN_ABS;
				sym[k].st_value = p->addr + g_slide;
				(*patched)++;
			}
		}
		return 0;
	}
	say("KSU_PATCH_ERR 没找到 SHT_SYMTAB\n");
	return -1;
}

/* ---------- /dev/kmsg 诊断（照 JANUS 的做法：先 SEEK_END，再读新记录） ---------- */

static int kmsg_arm(void)
{
	int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);

	if (fd < 0)
		return -1;
	/* /dev/kmsg 支持 lseek；SEEK_END 把读位置挪到当前最新一条之后，
	 * 这样之后 read 到的就只有本次 finit_module 产生的记录。 */
	if (lseek(fd, 0, SEEK_END) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void kmsg_dump(int fd)
{
	char buf[512];
	int shown = 0;

	if (fd < 0) {
		say("KMSG=<open 失败>\n");
		return;
	}
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break; /* EAGAIN：读完了 */
		}
		if (n == 0)
			break;
		buf[n] = 0;
		{
			char *semi = strchr(buf, ';');
			char *msg = semi ? semi + 1 : buf;
			size_t l = strlen(msg);

			while (l > 0 && (msg[l - 1] == '\n' || msg[l - 1] == '\r'))
				msg[--l] = 0;
			say("KMSG> %s\n", msg);
			if (++shown >= 40) {
				say("KMSG> ...(还有更多)\n");
				break;
			}
		}
	}
	if (shown == 0)
		say("KMSG=<本次加载没有产生内核日志>\n");
}

/* ---------- 单次加载尝试 ---------- */

static int try_one(const char *ko)
{
	unsigned char *img;
	size_t len = 0, done = 0;
	int patched = 0, missing = 0, mfd = -1, kfd, ret;
	const char *used = ko;

	say("--- TRY ko=%s\n", ko);
	img = slurp(ko, &len);
	if (img == NULL) {
		say("RESULT_ONE=KO_OPEN_FAIL errno=%d (%s)\n", errno, strerror(errno));
		return -1;
	}
	if (patch_symbols(img, len, &patched, &missing) != 0) {
		free(img);
		return -1;
	}
	say("KSU_PATCH patched=%d missing=%d slide=0x%llx\n", patched, missing,
	       g_slide);
	if (missing > 0 || patched == 0) {
		free(img);
		say("RESULT_ONE=PATCH_FAILED\n");
		return -1;
	}

	/* 1.90: 证据文件只在失败时写（成功路径省掉 472KB 的一次落盘）。 */
	{
		int wfd = -1;

		if (getenv("KSU_KEEP_LIVE_KO") != NULL)
			wfd = open(LIVE_KO, O_WRONLY | O_CREAT | O_TRUNC |
				   O_CLOEXEC, 0644);

		if (wfd >= 0) {
			while (done < len) {
				ssize_t wr = write(wfd, img + done, len - done);

				if (wr <= 0)
					break;
				done += (size_t)wr;
			}
			close(wfd);
		}
	}

	/* 打完补丁的镜像写进 memfd，直接对 memfd 调 finit_module */
	mfd = (int)syscall(SYS_memfd_create, "ksu", 1 /* MFD_CLOEXEC */);
	if (mfd >= 0) {
		size_t off = 0;

		while (off < len) {
			ssize_t wr = write(mfd, img + off, len - off);

			if (wr <= 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			off += (size_t)wr;
		}
		if (off != len) {
			say("MEMFD_WRITE short=%zu/%zu errno=%d\n", off, len, errno);
			close(mfd);
			mfd = -1;
		} else if (lseek(mfd, 0, SEEK_SET) != 0) {
			say("MEMFD_SEEK errno=%d\n", errno);
			close(mfd);
			mfd = -1;
		}
	} else {
		say("MEMFD_FAIL errno=%d，退回用文件加载\n", errno);
	}
	if (mfd < 0) {
		/* memfd 不可用时退回普通文件：这时才把打好补丁的镜像落盘。 */
		int wfd = open(LIVE_KO, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
			       0644);

		if (wfd < 0) {
			say("RESULT_ONE=KO_OPEN_FAIL errno=%d\n", errno);
			free(img);
			return -1;
		}
		{
			size_t off = 0;

			while (off < len) {
				ssize_t wr = write(wfd, img + off, len - off);

				if (wr <= 0) {
					if (errno == EINTR)
						continue;
					break;
				}
				off += (size_t)wr;
			}
		}
		close(wfd);
		mfd = open(LIVE_KO, O_RDONLY | O_CLOEXEC);
		if (mfd < 0) {
			say("RESULT_ONE=KO_OPEN_FAIL errno=%d\n", errno);
			free(img);
			return -1;
		}
	}

	kfd = kmsg_arm();
	errno = 0;
	say("PRE_FINIT ko=%s len=%zu（下一行如果没出现就是内核在这一步挂了）\n",
	       used, len);
	ret = (int)syscall(SYS_finit_module, mfd, "", 0);
	{
		int e = errno;

		say("FINIT_RET result=%d errno=%d (%s) src=%s\n", ret, e,
		       strerror(e), used);
		close(mfd);
		if (ret == 0) {
			say("SYSMOD=%d\n", access("/sys/module/kernelsu", F_OK) == 0);
			if (kfd >= 0)
				close(kfd);
			free(img);
			say("RESULT_ONE=LOADED\n");
			return 0;
		}
		switch (e) {
		case EPERM:
			say("HINT=EPERM：模块被拉黑（module_blacklist）/ 缺 CAP_SYS_MODULE\n");
			break;
		case ENOEXEC:
			say("HINT=ENOEXEC：见下面 KMSG 的原话（vermagic/CRC/重定位溢出/PLT 段）\n");
			break;
		case ENOENT:
			say("HINT=ENOENT：还有符号没解析到（Unknown symbol，见 KMSG）\n");
			break;
		case EEXIST:
			say("HINT=EEXIST：同名模块已在\n");
			break;
		default:
			break;
		}
	}
	kmsg_dump(kfd);
	if (kfd >= 0)
		close(kfd);
	/* 失败才把打好补丁的镜像落盘留证据（成功路径不再多一次 472KB 写盘）。 */
	{
		int wfd = open(LIVE_KO, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
			       0644);

		if (wfd >= 0) {
			size_t off = 0;

			while (off < len) {
				ssize_t wr = write(wfd, img + off, len - off);

				if (wr <= 0) {
					if (errno == EINTR)
						continue;
					break;
				}
				off += (size_t)wr;
			}
			close(wfd);
		}
	}
	free(img);
	say("RESULT_ONE=FAILED\n");
	return -1;
}

/* ---------- 诊断：模块到底被内核放到哪了 ----------
 * ADRP（重定位 275）只有 ±4GB 的页距离，一旦模块被放到远离内核的 vmalloc 区就会
 * "overflow in relocation type 275"。所以这里把三件事打出来：
 *   1) /sys/module/kernel/sections/.text —— 内核自己的 .text，验证 slide 有没有算错
 *   2) 已加载模块的 .text —— 看模块区是不是贴着内核
 *   3) kprobe 读 module_direct_base / module_plt_base（execmem 给模块选的窗口），
 *      再用 kretprobe 抓 execmem_alloc 的返回值（本次 finit_module 实际拿到的地址）
 */

#define TRACEFS "/sys/kernel/tracing"

static int wfile(const char *path, const char *s, int append)
{
	int flags = O_WRONLY | O_CLOEXEC | (append ? O_APPEND : 0);
	int fd = open(path, flags);
	ssize_t n;

	if (fd < 0)
		return -errno;
	n = write(fd, s, strlen(s));
	close(fd);
	return n < 0 ? -errno : 0;
}

/* 栈 dump 那种「9a70: c97a9aa0 ffffffc0 ...」的行，抓崩溃要点时没用，刷屏还占日志行 */
static int looks_hexdump(const char *s)
{
	int words = 0;

	while (*s != 0) {
		int k = 0;

		while (isxdigit((unsigned char)s[k]))
			k++;
		if (k == 8 && (s[k] == ' ' || s[k] == '\n' || s[k] == '\r' || s[k] == 0))
			words++;
		s += k > 0 ? k : 1;
	}
	return words >= 3;
}

/* 上一次开机崩了的话，panic 尾巴在 /sys/fs/pstore 里；抓一段出来。
 * 崩溃要点（Unable to handle / pc : / lr : / Comm:）在 dump 的**开头**，
 * 只取末尾 2.4KB 会把它切掉，所以窗口放大到 16KB，并顺手把整份 ramoops
 * 拷到 /data/local/tmp/ksu_ramoops.txt，方便事后慢慢看。 */
static void pstore_tail(void)
{
	static const char *paths[] = {
		"/sys/fs/pstore/console-ramoops-0",
		"/sys/fs/pstore/console-ramoops",
		"/sys/fs/pstore/dmesg-ramoops-0",
	};
	int i;

	for (i = 0; i < (int)(sizeof(paths) / sizeof(paths[0])); i++) {
		FILE *f = fopen(paths[i], "re");
		long sz;
		static char buf[16385];
		size_t n;

		if (f == NULL)
			continue;
		if (fseek(f, 0, SEEK_END) != 0) {
			fclose(f);
			continue;
		}
		sz = ftell(f);
		if (sz <= 0) {
			fclose(f);
			continue;
		}
		/* 顺手存一份完整的（root 通道里能拷） */
		{
			int in = open(paths[i], O_RDONLY | O_CLOEXEC);
			int out = open("/data/local/tmp/ksu_ramoops.txt",
				       O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

			if (in >= 0 && out >= 0) {
				char cbuf[4096];
				ssize_t r;

				while ((r = read(in, cbuf, sizeof(cbuf))) > 0)
					if (write(out, cbuf, (size_t)r) != r)
						break;
				say("PSTORE_COPY /data/local/tmp/ksu_ramoops.txt size=%ld\n", sz);
			}
			if (in >= 0)
				close(in);
			if (out >= 0)
				close(out);
		}
		if (sz > (long)sizeof(buf) - 1)
			fseek(f, sz - (long)sizeof(buf) + 1, SEEK_SET);
		else
			fseek(f, 0, SEEK_SET);
		n = fread(buf, 1, sizeof(buf) - 1, f);
		fclose(f);
		buf[n] = 0;
		say("PSTORE> %s 末 %zu 字节（%ld 全量已拷到 /data/local/tmp/ksu_ramoops.txt）：\n",
		    paths[i], n, sz);
		{
			char *p = buf;
			int lines = 0;

			while (*p != 0 && lines < 110) {
				char *nl = strchr(p, '\n');
				size_t l = nl ? (size_t)(nl - p) : strlen(p);
				char one[400];

				if (l > sizeof(one) - 1)
					l = sizeof(one) - 1;
				memcpy(one, p, l);
				one[l] = 0;
				if (strspn(one, " \t\r") != l && !looks_hexdump(one)) {
					say("PSTORE> %s\n", one);
					lines++;
				}
				if (nl == NULL)
					break;
				p = nl + 1;
			}
		}
		return;
	}
	say("PSTORE> <没有上次崩溃记录>\n");
}

static void dump_lines(const char *path, const char *tag, int max,
		       const char *filter)
{
	FILE *f = fopen(path, "re");
	char line[1024];
	int n = 0;

	if (f == NULL) {
		say("%s> <open errno=%d>\n", tag, errno);
		return;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		size_t l = strlen(line);

		while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r'))
			line[--l] = 0;
		if (filter != NULL && strstr(line, filter) == NULL)
			continue;
		say("%s> %s\n", tag, line);
		if (++n >= max) {
			say("%s> ...(截断)\n", tag);
			break;
		}
	}
	fclose(f);
	if (n == 0)
		say("%s> <无内容>\n", tag);
}

static unsigned long long read_hex_file(const char *path, int *ok)
{
	char buf[128];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	*ok = 0;
	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = 0;
	*ok = 1;
	return strtoull(buf, NULL, 16);
}

static void diag_region(void)
{
	int ok = 0;
	unsigned long long v = read_hex_file("/sys/module/kernel/sections/.text", &ok);

	if (ok) {
		unsigned long long sl = v - LINK_BASE;

		say("KERNEL_TEXT=0x%llx slide_from_text=0x%llx slide_match=%d\n",
		       v, sl, sl == g_slide);
	} else {
		say("KERNEL_TEXT=<读不到 /sys/module/kernel/sections/.text>\n");
	}
	dump_lines("/proc/modules", "MODULES", 4, NULL);
	{
		DIR *d = opendir("/sys/module");
		struct dirent *de;
		int n = 0;

		if (d != NULL) {
			while ((de = readdir(d)) != NULL && n < 4) {
				char p[512];

				if (de->d_name[0] == '.')
					continue;
				snprintf(p, sizeof(p),
					 "/sys/module/%s/sections/.text",
					 de->d_name);
				v = read_hex_file(p, &ok);
				if (!ok)
					continue;
				say("MOD_TEXT %s=0x%llx\n", de->d_name, v);
				n++;
			}
			closedir(d);
		}
	}
}

static int diag_probe_arm(void)
{
	int r = 0;

	(void)wfile(TRACEFS "/tracing_on", "0", 0);
	(void)wfile(TRACEFS "/trace", "\n", 0);
	r |= wfile(TRACEFS "/kprobe_events",
		   "p:k90md do_filp_open md=@module_direct_base:u64"
		   " plt=@module_plt_base:u64\n", 1);
	r |= wfile(TRACEFS "/kprobe_events",
		   "r:k90ex execmem_alloc ret=$retval\n", 1);
	r |= wfile(TRACEFS "/events/kprobes/k90md/enable", "1", 0);
	r |= wfile(TRACEFS "/events/kprobes/k90ex/enable", "1", 0);
	r |= wfile(TRACEFS "/tracing_on", "1", 0);
	say("KPROBE_ARM rc=%d\n", r);
	return r;
}

static void diag_probe_dump(void)
{
	(void)wfile(TRACEFS "/tracing_on", "0", 0);
	dump_lines(TRACEFS "/trace", "KPROBE", 30, "k90");
	(void)wfile(TRACEFS "/events/kprobes/k90md/enable", "0", 0);
	(void)wfile(TRACEFS "/events/kprobes/k90ex/enable", "0", 0);
	(void)wfile(TRACEFS "/kprobe_events", "-:k90md\n-:k90ex\n", 1);
}

int main(int argc, char **argv)
{
	const char *slide_arg = argc > 1 ? argv[1] : NULL;
	const char **kos;
	int nko = 0, i, loaded = 0;
	struct utsname un;

	setvbuf(stdout, NULL, _IONBF, 0);
	{
		const char *lp = getenv("K90_LOG");

		if (lp != NULL && lp[0] != 0) {
			int lfd = open(lp, O_WRONLY | O_CREAT | O_APPEND | O_SYNC |
				       O_CLOEXEC, 0644);

			if (lfd >= 0)
				g_log = fdopen(lfd, "a");
			if (g_log != NULL)
				setvbuf(g_log, NULL, _IONBF, 0);
		}
	}
	say("KSULOAD_START slide_arg=%s\n", slide_arg ? slide_arg : "-");
	if (uname(&un) == 0)
		say("UNAME=%s %s\n", un.release, un.machine);
	say("ID uid=%u euid=%u gid=%u capeff=%llx\n", (unsigned)getuid(),
	       (unsigned)geteuid(), (unsigned)getgid(), read_caps());
	read_one("/proc/sys/kernel/modules_disabled", "MODULES_DISABLED");
	read_one("/sys/fs/selinux/enforce", "ENFORCE");
	if (module_present("kernelsu")) {
		say("RESULT=ALREADY_LOADED\n");
		return 0;
	}

	/* slide：hex 或 .slide 文件 → /proc/kallsyms _text */
	resolve_slide(slide_arg);
	say("SLIDE=0x%llx src=%s\n", g_slide, g_slide_src);
	/* 1.90: 这几项都是纯诊断，只在排查时（KSU_DIAG=1）或失败后跑，
	 * 成功路径上少掉 /dev/kmsg 全量扫、pstore 全量读+拷贝、/sys/module
	 * 遍历和 kprobe 布防，实测每次约 0.1~0.2s。 */
	if (getenv("KSU_DIAG") != NULL) {
		boot_offset_hint();
		pstore_tail();
	}
	if (strcmp(g_slide_src, "none") == 0) {
		/* 拿不到 slide 就不能瞎打：ABS 地址错了内核不会校验，用起来直接崩 */
		say("RESULT=NEED_SLIDE（先成功跑一次一键提权，或手动传 slide）\n");
		return 1;
	}

	kos = (const char **)malloc(sizeof(char *) * MAX_KO);
	if (kos == NULL)
		return 1;
	if (argc > 2) {
		for (i = 2; i < argc && nko < MAX_KO; i++)
			kos[nko++] = argv[i];
	} else {
		for (i = 0; i < MAX_KO && g_default_ko[i] != NULL; i++)
			kos[nko++] = g_default_ko[i];
	}

	if (getenv("KSU_DIAG") != NULL) {
		diag_region();
		(void)diag_probe_arm();
		{
			/* 触发一次 do_filp_open，让 kprobe 把 execmem 窗口读出来 */
			int tfd = open("/system/bin/sh", O_RDONLY | O_CLOEXEC);

			if (tfd >= 0)
				close(tfd);
		}
	}

	for (i = 0; i < nko && !loaded; i++) {
		if (try_one(kos[i]) == 0)
			loaded = 1;
	}
	if (!loaded) {
		/* 失败才收集现场：pstore 尾巴 + 摘掉可能残留的探针。 */
		pstore_tail();
		diag_probe_dump();
	}
	say("RESULT=%s\n", loaded ? "LOADED" : "FAILED");
	return loaded ? 0 : 1;
}
