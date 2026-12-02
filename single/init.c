/* PID 1 of the single-record system: show the banner, run the shell, and
 * power the machine off when the shell exits. Kept free of stdio so that it
 * costs only a few kilobytes of the 64 KB record. */
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

static void say(const char *s) { write(1, s, strlen(s)); }

int main(void)
{
    char buf[512];
    int n, fd = open("/etc/motd", O_RDONLY);
    while (fd >= 0 && (n = read(fd, buf, sizeof buf)) > 0)
        write(1, buf, n);

    pid_t shell = fork();
    if (shell == 0) {
        setsid();
        ioctl(0, TIOCSCTTY, 1);
        chdir("/root");
        setenv("HOME", "/root", 1); /* sash sources $HOME/.aliasrc */
        execl("/bin/sash", "sash", "-a", "-q", "-p", "dns-record> ", (char *)0);
        say("init: cannot run /bin/sash\n");
        _exit(1);
    }
    while (wait(0) != shell)
        ;
    say("init: shell exited, powering off\n");
    sync();
    reboot(RB_POWER_OFF);
    return 0;
}
