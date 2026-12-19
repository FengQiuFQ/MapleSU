#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int transfer(int bytes) {
    int sockets[2], file, received = -1;
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets) != 0) return 1;
    file = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (file < 0) return 2;
    char byte = 'x';
    struct iovec iov = { &byte, (size_t)bytes };
    union { struct cmsghdr alignment; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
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
    errno = EDOM;
    ssize_t sent = sendmsg(sockets[0], &message, 0);
    int send_errno = errno;
    if (sent != bytes || send_errno != EDOM) return 3;
    memset(control.bytes, 0, sizeof(control.bytes));
    message.msg_controllen = sizeof(control.bytes);
    errno = ERANGE;
    ssize_t result = recvmsg(sockets[1], &message, MSG_CMSG_CLOEXEC);
    int recv_errno = errno;
    if (result != bytes || recv_errno != ERANGE || (message.msg_flags & MSG_CTRUNC)) return 4;
    header = CMSG_FIRSTHDR(&message);
    if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
        header->cmsg_len != CMSG_LEN(sizeof(int))) return 5;
    memcpy(&received, CMSG_DATA(header), sizeof(received));
    if (received < 0 || !(fcntl(received, F_GETFD) & FD_CLOEXEC)) return 6;
    printf("FD_TRANSFER_PASS bytes=%d sent=%zd received=%zd control=%zu flags=%x send_errno=%d recv_errno=%d\n",
           bytes, sent, result, (size_t)message.msg_controllen, message.msg_flags, send_errno, recv_errno);
    close(received); close(file); close(sockets[0]); close(sockets[1]);
    return 0;
}

int main(void) {
    int code = transfer(1);
    if (!code) code = transfer(0);
    if (code) fprintf(stderr, "FD_TRANSFER_FAIL stage=%d errno=%d\n", code, errno);
    return code;
}
