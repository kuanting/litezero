/* pin <cpu> <program> [args...] -- run a program bound to one CPU.
 * The board's PetaLinux image has no taskset (neither util-linux nor BusyBox),
 * so this stands in for `taskset -c <cpu>` from the harness README. */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: pin <cpu> <program> [args...]\n"); return 1; }
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(atoi(argv[1]), &set);
    if (sched_setaffinity(0, sizeof set, &set) != 0) { perror("pin: sched_setaffinity"); return 1; }
    execvp(argv[2], &argv[2]);
    perror("pin: exec");
    return 127;
}
