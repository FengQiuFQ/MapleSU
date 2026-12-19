#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/* Diagnostic only: every peer is our own child; no init/zygote target or policy edit. */
static int context(const char *requested, const char *role) {
    char actual[128] = {0};
    if (requested) {
        int fd = open("/proc/thread-self/attr/current", O_WRONLY | O_CLOEXEC);
        if (fd < 0) { printf("context_open role=%s errno=%d\n", role, errno); return 0; }
        errno = 0;
        ssize_t written = write(fd, requested, strlen(requested));
        int error = errno;
        int closed = close(fd);
        printf("context_write role=%s wanted=%s bytes=%zd errno=%d close=%d\n",
               role, requested, written, error, closed);
        if (written != (ssize_t)strlen(requested) || closed) return 0;
    }
    int fd = open("/proc/thread-self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("context_read role=%s errno=%d\n", role, errno);
        return requested == NULL;
    }
    ssize_t count = read(fd, actual, sizeof(actual) - 1);
    int error = errno;
    close(fd);
    if (count < 0) { printf("context_read role=%s errno=%d\n", role, error); return 0; }
    while (count && (actual[count - 1] == '\n' || actual[count - 1] == 0)) actual[--count] = 0;
    printf("context_actual role=%s pid=%d uid=%d value=%s\n", role, getpid(), getuid(), actual);
    return requested == NULL || !strcmp(requested, actual);
}

static int send_file(int socket, const char *label) {
    if (!context(label, "sender")) return 20;
    int file = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (file < 0) { printf("sender_open errno=%d\n", errno); return 21; }
    union { struct cmsghdr alignment; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    char byte = 'x';
    struct iovec iov = { &byte, 0 };
    struct msghdr message = {0};
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control.bytes;
    message.msg_controllen = sizeof(control.bytes);
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &file, sizeof(file));
    errno = 0;
    ssize_t sent = sendmsg(socket, &message, MSG_NOSIGNAL);
    int error = errno;
    printf("sendmsg bytes=%zd errno=%d file=%d control=%zu\n", sent, error, file,
           (size_t)message.msg_controllen);
    close(file);
    return sent == 0 ? 0 : 22;
}

static int receive_file(int socket) {
    struct pollfd wait = { socket, POLLIN, 0 };
    errno = 0;
    int polled = poll(&wait, 1, 2000);
    printf("receiver_poll result=%d revents=%x errno=%d\n", polled, wait.revents, errno);
    if (polled != 1 || !(wait.revents & POLLIN)) return 30;
    union { struct cmsghdr alignment; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    char byte = 0;
    struct iovec iov = { &byte, 1 };
    struct msghdr message = {0};
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    message.msg_control = control.bytes;
    message.msg_controllen = sizeof(control.bytes);
    errno = 0;
    ssize_t count = recvmsg(socket, &message, MSG_CMSG_CLOEXEC);
    int error = errno;
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    printf("recvmsg bytes=%zd errno=%d flags=%x control=%zu cmsg_present=%d\n",
           count, error, message.msg_flags, (size_t)message.msg_controllen, header != NULL);
    int received = -1;
    if (header) {
        printf("cmsg level=%d type=%d bytes=%zu\n", header->cmsg_level, header->cmsg_type,
               (size_t)header->cmsg_len);
        if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
                header->cmsg_len == CMSG_LEN(sizeof(int)))
            memcpy(&received, CMSG_DATA(header), sizeof(received));
    }
    if (received < 0) return 31;
    char path[64], target[128] = {0};
    snprintf(path, sizeof(path), "/proc/self/fd/%d", received);
    ssize_t length = readlink(path, target, sizeof(target) - 1);
    int descriptor_flags = fcntl(received, F_GETFD);
    printf("received_fd=%d flags=%x target=%s readlink_bytes=%zd\n",
           received, descriptor_flags, target, length);
    close(received);
    return count == 0 && !(message.msg_flags & MSG_CTRUNC) &&
           descriptor_flags >= 0 && (descriptor_flags & FD_CLOEXEC) &&
           length == 9 && !strcmp(target, "/dev/null") ? 0 : 32;
}

static int one_case(const char *sender_context, const char *receiver_context) {
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets)) return 10;
    /* Set receiver before fork; sender transitions only itself if requested. */
    if (!context(receiver_context, "receiver")) { close(sockets[0]); close(sockets[1]); return 11; }
    pid_t sender = fork();
    if (sender < 0) { close(sockets[0]); close(sockets[1]); return 12; }
    if (!sender) {
        close(sockets[1]);
        int code = send_file(sockets[0], sender_context);
        close(sockets[0]);
        _exit(code);
    }
    close(sockets[0]);
    int received = receive_file(sockets[1]);
    close(sockets[1]);
    if (received == 30) kill(sender, SIGKILL);
    int status = 0;
    pid_t waited = waitpid(sender, &status, 0);
    printf("sender_wait pid=%d result=%d status=%x\n", sender, waited, status);
    return received ? received : (waited == sender && WIFEXITED(status) ? WEXITSTATUS(status) : 13);
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (argc != 2 || (strcmp(argv[1], "--host") && strcmp(argv[1], "--matrix"))) return 2;
    int host = !strcmp(argv[1], "--host");
    const char *labels[] = {"u:r:shell:s0", "u:r:init:s0"};
    int failed = 0;
    for (int i = 0; i < (host ? 1 : 4); ++i) {
        const char *send = host ? NULL : labels[i / 2];
        const char *receive = host ? NULL : labels[i % 2];
        printf("CASE_BEGIN index=%d sender=%s receiver=%s\n", i, send ? send : "inherited",
               receive ? receive : "inherited");
        pid_t child = fork();
        if (child < 0) return 3;
        if (!child) _exit(one_case(send, receive));
        int status = 0;
        pid_t waited = waitpid(child, &status, 0);
        int code = waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : 99;
        printf("CASE_END index=%d exit=%d\n", i, code);
        failed |= code != 0;
    }
    printf("MATRIX_OBSERVED failures=%d (cross-context denial is evidence, not EOF)\n", failed);
    return failed ? 1 : 0;
}
