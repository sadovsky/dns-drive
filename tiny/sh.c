/* The entire userland of the 4 KB system: PID 1 and a shell in one static
 * binary with no C library, only raw Linux system calls (x86-64).
 * Built-ins: help echo cat ls cd pwd mkdir rm ps exit, plus "> file"
 * redirection and running external programs by path. */

enum { READ, WRITE, OPEN, CLOSE, IOCTL = 16, FORK = 57, EXECVE = 59, EXIT = 60, WAIT4 = 61,
       GETCWD = 79, CHDIR = 80, MKDIR = 83, UNLINK = 87, SYNC = 162, REBOOT = 169,
       GETDENTS64 = 217 };

static long sys(long n, long a, long b, long c, long d)
{
    long ret;
    register long r10 __asm__("r10") = d;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

static int out = 1;

static int len(const char *s)
{
    int n = 0;
    while (s[n])
        n++;
    return n;
}

static void put(const char *s) { sys(WRITE, out, (long)s, len(s), 0); }

static int same(const char *a, const char *b)
{
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

static void cat(const char *path)
{
    char buf[512];
    long n, fd = sys(OPEN, (long)path, 0, 0, 0);
    if (fd < 0)
        return put("cannot open\n");
    while ((n = sys(READ, fd, (long)buf, sizeof buf, 0)) > 0)
        sys(WRITE, out, (long)buf, n, 0);
    sys(CLOSE, fd, 0, 0, 0);
}

/* List a directory. With ps set, list processes: numeric entries of /proc
 * followed by the contents of their comm file. */
static void ls(const char *path, int ps)
{
    char buf[1024], name[40];
    long n, fd = sys(OPEN, (long)path, 0200000 /* O_DIRECTORY */, 0, 0);
    if (fd < 0)
        return put("cannot open\n");
    while ((n = sys(GETDENTS64, fd, (long)buf, sizeof buf, 0)) > 0) {
        for (long pos = 0; pos < n; pos += *(unsigned short *)(buf + pos + 16)) {
            char *entry = buf + pos + 19, type = buf[pos + 18];
            if (ps) {
                if (*entry < '0' || *entry > '9')
                    continue;
                char *p = name;
                for (const char *s = "/proc/"; *s;) *p++ = *s++;
                for (const char *s = entry; *s;) *p++ = *s++;
                for (const char *s = "/comm"; *s;) *p++ = *s++;
                *p = 0;
                put(entry);
                put("\t");
                cat(name);
            } else {
                put(entry);
                put(type == 4 ? "/\n" : "\n");
            }
        }
    }
    sys(CLOSE, fd, 0, 0, 0);
}

static void run(char **argv, int argc)
{
    char buf[256];
    char *cmd = argv[0], *arg = argc > 1 ? argv[1] : 0;

    if (same(cmd, "help"))
        put("help echo cat ls cd pwd mkdir rm ps exit   (also: cmd > file, /path/to/program)\n");
    else if (same(cmd, "echo")) {
        for (int i = 1; i < argc; i++) {
            put(argv[i]);
            put(i + 1 < argc ? " " : "");
        }
        put("\n");
    } else if (same(cmd, "cat"))
        for (int i = 1; i < argc; i++)
            cat(argv[i]);
    else if (same(cmd, "ls"))
        ls(arg ? arg : ".", 0);
    else if (same(cmd, "ps"))
        ls("/proc", 1);
    else if (same(cmd, "cd")) {
        if (sys(CHDIR, (long)(arg ? arg : "/"), 0, 0, 0) < 0)
            put("cannot cd\n");
    } else if (same(cmd, "pwd")) {
        if (sys(GETCWD, (long)buf, sizeof buf, 0, 0) > 0) {
            put(buf);
            put("\n");
        }
    } else if (same(cmd, "mkdir") && arg)
        sys(MKDIR, (long)arg, 0755, 0, 0);
    else if (same(cmd, "rm") && arg)
        sys(UNLINK, (long)arg, 0, 0, 0);
    else if (same(cmd, "exit")) {
        put("powering off\n");
        sys(SYNC, 0, 0, 0, 0);
        sys(REBOOT, 0xfee1dead, 672274793, 0x4321fedc, 0);
        sys(EXIT, 0, 0, 0, 0); /* only reached when not running as root */
    } else {
        long pid = sys(FORK, 0, 0, 0, 0);
        if (pid == 0) {
            argv[argc] = 0;
            sys(EXECVE, (long)cmd, (long)argv, 0, 0);
            put("unknown command, try help\n");
            sys(EXIT, 1, 0, 0, 0);
        }
        sys(WAIT4, pid, 0, 0, 0);
    }
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
    char line[256], *argv[17];

    put("\n  This Linux userland is one DNS TXT record under 4 KB.\n"
        "  It is a single static binary with no C library. Type help.\n\n");
    for (;;) {
        put("4k$ ");
        long n = sys(READ, 0, (long)line, sizeof line - 1, 0);
        if (n <= 0) { /* end of input: shut down rather than spin */
            char *bye[] = { "exit" };
            run(bye, 1);
        }
        line[n] = 0;
        int argc = 0;
        for (char *p = line; *p && argc < 16;) {
            while (*p == ' ' || *p == '\n')
                *p++ = 0;
            if (!*p)
                break;
            argv[argc++] = p;
            while (*p && *p != ' ' && *p != '\n')
                p++;
        }
        if (!argc)
            continue;
        if (argc > 2 && same(argv[argc - 2], ">")) {
            long fd = sys(OPEN, (long)argv[argc - 1], 01101 /* O_WRONLY|O_CREAT|O_TRUNC */, 0644, 0);
            if (fd < 0) {
                put("cannot write\n");
                continue;
            }
            out = fd;
            argc -= 2;
        }
        run(argv, argc);
        if (out != 1) {
            sys(CLOSE, out, 0, 0, 0);
            out = 1;
        }
    }
}
