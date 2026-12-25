#define _GNU_SOURCE
#include <unistd.h>
#include <grp.h>
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: runas2000 <prog> [args...]\n"); return 2; }
    if (setgroups(0, NULL) != 0) perror("setgroups");
    if (setresgid(2000, 2000, 2000) != 0) perror("setresgid");
    if (setresuid(2000, 2000, 2000) != 0) perror("setresuid");
    execvp(argv[1], &argv[1]);
    perror("execvp");
    return 127;
}
