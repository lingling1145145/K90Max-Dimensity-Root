// SPDX-License-Identifier: GPL-2.0-only
/*
 * K90 Max（MTK 6.12.69）root helper。
 *
 * 由 UMH call_usermodehelper_exec_work 在 kernel 上下文拉起，argv[1] 是 marker 路径
 * （与 XRING 的 helper 契约一致）。做的事：
 *   1. 把 uid/euid/SELinux 状态写进 marker（App 读这块判断结果）
 *   2. 改成 permissive（只降不升，重启后内核复位）
 *   3. fork 一个 root 守护进程，在 <marker>.sock 上监听 unix socket，
 *      收到的每条命令行交给 /system/bin/sh -c 执行，输出回传
 *   4. 父进程写 RESULT=ROOT_READY 后退出，避免 UMH 的 wait 卡住链引擎
 *
 * 为什么不做 KSU：KernelSU/ksufd 模块必须按 6.12 内核重建，当前没有对应 KMI 的
 * 模块，所以先给一条真正的 root 通道（uid 0 + sh），模块到位后可由它加载。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/syscall.h>

#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

#define DEFAULT_MARKER "/data/local/tmp/k90_marker.txt"
#define SOCK_TAIL ".sock"
#define OUT_MAX (256 * 1024)

static int logfd = -1;

static void logline(const char *fmt, ...)
{
	va_list ap;
	char buf[2048];
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n <= 0)
		return;
	if (logfd >= 0) {
		(void)write(logfd, buf, (size_t)n);
		(void)fsync(logfd);
	}
}

static long long now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static int read_small(const char *path, char *buf, size_t len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, len - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = 0;
	return 0;
}

static int write_small(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -errno;
	n = write(fd, val, strlen(val));
	close(fd);
	return n < 0 ? -errno : 0;
}

static int run_capture(const char *cmd, char *out, size_t cap)
{
	FILE *f;
	size_t used = 0;
	char line[1024];

	f = popen(cmd, "r");
	if (f == NULL)
		return -1;
	while (fgets(line, sizeof(line), f) != NULL) {
		size_t n = strlen(line);

		if (used + n + 1 >= cap)
			break;
		memcpy(out + used, line, n);
		used += n;
	}
	out[used] = 0;
	pclose(f);
	return (int)used;
}

/*
 * 把引擎埋下的 hazard socket 引用接管到 root 守护进程里。
 *
 * 引擎的 keeper 进程（comm = kfd-holdN）拿着 StageA/race 的 hazard fd，
 * 但它们和 App 同一个 uid，用户划掉后台卡片 / 清最近任务时会被系统连同
 * App 一起杀掉 → fd 被关 → walk 到悬空的 OOO 树 → oops → panic 重启。
 *
 * 守护进程是 uid 0（UMH 拉起、挂在 kthreadd 下面），划卡片杀不到它。这里用
 * pidfd_open + pidfd_getfd 把 keeper 的每个 fd 复制一份到自己 fd 表里，
 * 从此就算 keeper 被 SIGKILL，内核里这些 socket 的引用计数仍 > 0，不会走
 * __tcp_close / tcp_v6_destroy_sock 那条析构路径。累积的 fd 永不关闭。
 */
#define HELD_MAX 65536
static int held_fds[HELD_MAX];
static int held_count;
static int held_pids;
static char held_seen[64][24];

static void hold_keeper_fds(void)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	long long t0 = now_ms();

	if (d == NULL)
		return;
	while ((de = readdir(d)) != NULL) {
		char comm[64], path[160];
		char *nl;
		FILE *f;
		DIR *fdd;
		struct dirent *fe;
		int pid, pidfd, got, n = 0, i, seen = 0;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		snprintf(path, sizeof(path), "/proc/%s/comm", de->d_name);
		f = fopen(path, "r");
		if (f == NULL)
			continue;
		if (fgets(comm, sizeof(comm), f) == NULL) {
			fclose(f);
			continue;
		}
		fclose(f);
		nl = strchr(comm, '\n');
		if (nl != NULL)
			*nl = 0;
		if (strncmp(comm, "kfd-hold", 8) != 0)
			continue;
		for (i = 0; i < held_pids && i < 64; i++)
			if (strcmp(held_seen[i], de->d_name) == 0)
				seen = 1;
		if (seen)
			continue;
		pid = atoi(de->d_name);
		pidfd = (int)syscall(__NR_pidfd_open, pid, 0);
		if (pidfd < 0) {
			logline("HOLD_PIDFD_OPEN_FAIL pid=%d comm=%s errno=%d\n",
				pid, comm, errno);
			continue;
		}
		snprintf(path, sizeof(path), "/proc/%d/fd", pid);
		fdd = opendir(path);
		if (fdd != NULL) {
			while ((fe = readdir(fdd)) != NULL) {
				int target;

				if (fe->d_name[0] < '0' || fe->d_name[0] > '9')
					continue;
				target = atoi(fe->d_name);
				got = (int)syscall(__NR_pidfd_getfd, pidfd,
						   target, 0);
				if (got < 0)
					continue;
				if (held_count < HELD_MAX)
					held_fds[held_count++] = got;
				/* 表满了也不关：漏着就是多一份引用 */
				n++;
			}
			closedir(fdd);
		}
		close(pidfd);
		held_pids++;
		if (held_pids <= 64) {
			snprintf(held_seen[held_pids - 1],
				 sizeof(held_seen[0]), "%s", de->d_name);
		}
		logline("HOLD_PID pid=%d comm=%s fds=%d total=%d\n",
			pid, comm, n, held_count);
	}
	closedir(d);
	logline("HOLD_TOTAL pids=%d fds=%d ms=%lld\n", held_pids, held_count, now_ms() - t0);
}

static void serve(int lsock, const char *marker)
{
	char cmd[4096];
	char *out = malloc(OUT_MAX);

	if (out == NULL)
		_exit(1);
	/* 不在启动时抢跑：App 拿到 RESULT=ROOT_READY 后会立刻发 @hold，
	 * 原来这里先跑一遍会让 accept 被堵住，@hold 只能干等（两遍扫描串起来）。
	 * 现在只在收到 @hold 时扫一遍。 */
	for (;;) {
		int c = accept(lsock, NULL, NULL);
		ssize_t n;

		if (c < 0) {
			if (errno == EINTR)
				continue;
			sleep(1);
			continue;
		}
		n = read(c, cmd, sizeof(cmd) - 1);
		if (n <= 0) {
			close(c);
			continue;
		}
		cmd[n] = 0;
		while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r'))
			cmd[--n] = 0;
		if (strcmp(cmd, "@hold") == 0) {
			char rep[160];
			int rl;
			long long t0 = now_ms();

			hold_keeper_fds();
			rl = snprintf(rep, sizeof(rep),
				      "HOLD_TOTAL pids=%d fds=%d ms=%lld\n",
				      held_pids, held_count, now_ms() - t0);
			(void)write(c, rep, (size_t)rl);
			close(c);
			continue;
		}
		logline("CMD %s\n", cmd);
		if (run_capture(cmd, out, OUT_MAX) < 0)
			snprintf(out, OUT_MAX, "EXEC_FAIL errno=%d\n", errno);
		(void)write(c, out, strlen(out));
		close(c);
	}
	(void)marker;
}

static void daemonize_and_serve(const char *marker)
{
	char spath[1024];
	struct sockaddr_un addr;
	int lsock;
	pid_t pid = fork();

	if (pid != 0)
		return;   /* 父进程继续收尾 */

	(void)setsid();
	if (chdir("/") != 0)
		{ /* ignore */ }
	/* 关掉继承来的 fd，只留日志 */
	{
		int fd;

		for (fd = 0; fd < 64; fd++)
			if (fd != logfd)
				close(fd);
	}
	snprintf(spath, sizeof(spath), "%s%s", marker, SOCK_TAIL);
	unlink(spath);
	lsock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (lsock < 0)
		_exit(1);
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", spath);
	if (bind(lsock, (struct sockaddr *)&addr, sizeof(addr)) != 0)
		_exit(1);
	(void)chmod(spath, 0666);
	if (listen(lsock, 8) != 0)
		_exit(1);
	logline("ROOT_DAEMON_UP pid=%d sock=%s uid=%u\n", (int)getpid(), spath, (unsigned)getuid());
	serve(lsock, marker);
	_exit(0);
}

int main(int argc, char **argv)
{
	const char *marker = argc > 1 ? argv[1] : DEFAULT_MARKER;
	char val[128] = "";
	struct utsname un;
	struct stat st;

	logfd = open(marker, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
	if (logfd >= 0)
		(void)fchmod(logfd, 0666);

	logline("K90_HELPER_START pid=%d uid=%u euid=%u gid=%u\n",
		(int)getpid(), (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid());
	/* Same clock as the engine's TRIGGER_MONO_MS (CLOCK_MONOTONIC), so the
	 * two lines give the true trigger -> helper-start latency. */
	logline("HELPER_MONO_MS=%lld\n", now_ms());
	if (uname(&un) == 0)
		logline("HELPER_UNAME=%s %s\n", un.release, un.machine);

	if (read_small("/sys/fs/selinux/enforce", val, sizeof(val)) == 0)
		logline("ENFORCE_BEFORE=%s\n", val);
	logline("ENFORCE_WRITE_0 err=%d\n", write_small("/sys/fs/selinux/enforce", "0"));

	if (getuid() != 0 && geteuid() != 0) {
		logline("RESULT=NOT_ROOT uid=%u\n", (unsigned)getuid());
		if (logfd >= 0)
			close(logfd);
		return 1;
	}

	daemonize_and_serve(marker);
	{
		char spath[1024];
		int i;

		snprintf(spath, sizeof(spath), "%s%s", marker, SOCK_TAIL);
		/* 原来固定 sleep(1) 等子进程 bind，白等 1s；改成 1ms 轮询，通常几毫秒就到位。 */
		for (i = 0; i < 1000; i++) {
			if (stat(spath, &st) == 0)
				break;
			usleep(1000);
		}
		logline("SOCK_READY=%d\n", stat(spath, &st) == 0);
	}
	logline("RESULT=ROOT_READY uid=%u\n", (unsigned)getuid());
	/* 引擎 wait_for_helper_done 认 KSU_HELPER_DONE 才会立刻收工，
	 * 否则它要空等 120 秒超时。这里只是标记 helper 已经收尾。 */
	logline("KSU_HELPER_DONE=1\n");
	if (logfd >= 0)
		close(logfd);
	return 0;
}
