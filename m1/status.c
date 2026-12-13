#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <time.h>
#include <unistd.h>

enum { TOKEN_BYTES = 16, TOKEN_SIZE = 2 * TOKEN_BYTES + 1, SERVICE_SIZE = 8 };
enum { ATTACH_DENIED = 10, MESSAGE_TIMEOUT = 11, INCOMPLETE = 12 };
static const char hex[] = "0123456789abcdef";
static const char version[] = "1";

struct request {
    char nonce[TOKEN_SIZE];
};

struct reply {
    char version[sizeof version];
    char service[SERVICE_SIZE];
    char instance[TOKEN_SIZE];
    char nonce[TOKEN_SIZE];
};

_Static_assert(sizeof(struct reply) == 76, "Unexpected IPC reply layout");

static volatile sig_atomic_t timer_armed;

static const char *errno_name(int error)
{
    switch (error) {
    case EPERM: return "EPERM";
    case EACCES: return "EACCES";
    case EAGAIN: return "EAGAIN";
    case EBADF: return "EBADF";
    case EFAULT: return "EFAULT";
    case EINTR: return "EINTR";
    case EINVAL: return "EINVAL";
    case EIO: return "EIO";
    case EMFILE: return "EMFILE";
    case ENFILE: return "ENFILE";
    case ENOENT: return "ENOENT";
    case ENOMEM: return "ENOMEM";
    case ENOTSUP: return "ENOTSUP";
    case ENXIO: return "ENXIO";
    case EOVERFLOW: return "EOVERFLOW";
    case ESRCH: return "ESRCH";
    case ETIMEDOUT: return "ETIMEDOUT";
    default: return "UNKNOWN";
    }
}

static void call_result(const char *call, intmax_t result, int error)
{
    if (result == -1) {
        printf("call=%s return=%jd errno=%d errno_name=%s detail=\"%s\"\n",
               call, result, error, errno_name(error), strerror(error));
    } else {
        printf("call=%s return=%jd errno=null\n", call, result);
    }
}

static int make_token(char token[TOKEN_SIZE])
{
    unsigned char bytes[TOKEN_BYTES];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd == -1) {
        call_result("open_urandom", -1, errno);
        return -1;
    }
    size_t used = 0;
    while (used < sizeof bytes) {
        ssize_t count = read(fd, bytes + used, sizeof bytes - used);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            int error = count == 0 ? EIO : errno;
            call_result("read_urandom", -1, error);
            close(fd);
            return -1;
        }
        used += (size_t)count;
    }
    close(fd);
    for (size_t i = 0; i < sizeof bytes; ++i) {
        token[2 * i] = hex[bytes[i] >> 4];
        token[2 * i + 1] = hex[bytes[i] & 15];
    }
    token[TOKEN_SIZE - 1] = '\0';
    return 0;
}

static int valid_service(const char *service_id)
{
    return strcmp(service_id, "status") == 0 || strcmp(service_id, "control") == 0;
}

static void init_reply_header(struct reply *reply, const char *service_id)
{
    memset(reply, 0, sizeof *reply);
    memcpy(reply->version, version, sizeof version);
    memcpy(reply->service, service_id, strlen(service_id) + 1);
}

static int serve(const char *service_id, int no_reply)
{
    struct reply reply;
    init_reply_header(&reply, service_id);
    if (make_token(reply.instance) == -1) {
        return INCOMPLETE;
    }
    int chid = ChannelCreate(0);
    int error = chid == -1 ? errno : 0;
    call_result("ChannelCreate", chid, error);
    if (chid == -1) {
        return INCOMPLETE;
    }
    printf("event=ready pid=%ld chid=%d flags=0 service=%s instance=%s no_reply=%d\n",
           (long)getpid(), chid, service_id, reply.instance, no_reply);
    for (;;) {
        union {
            struct _pulse pulse;
            struct request request;
        } message;
        struct _msg_info info;
        rcvid_t rcvid = MsgReceive(chid, &message, sizeof message, &info);
        if (rcvid == 0 || (rcvid == -1 && errno == EINTR)) {
            continue;
        }
        if (rcvid == -1) {
            call_result("MsgReceive", rcvid, errno);
            return INCOMPLETE;
        }
        if (info.srcmsglen != (int)sizeof message.request ||
            info.msglen != (int)sizeof message.request ||
            message.request.nonce[TOKEN_SIZE - 1] != '\0' ||
            strspn(message.request.nonce, hex) != TOKEN_SIZE - 1) {
            printf("event=invalid_request rcvid=%jd\n", (intmax_t)rcvid);
            MsgError(rcvid, EINVAL);
            continue;
        }
        printf("event=received call=MsgReceive return=%jd pid=%ld chid=%d client_pid=%ld "
               "service=%s instance=%s nonce=%s\n", (intmax_t)rcvid, (long)getpid(), chid,
               (long)info.pid, service_id, reply.instance, message.request.nonce);
        if (no_reply) {
            printf("event=withholding_reply nonce=%s\n", message.request.nonce);
            for (;;) {
                pause();
            }
        }
        memcpy(reply.nonce, message.request.nonce, sizeof reply.nonce);
        int result = MsgReply(rcvid, 0, &reply, sizeof reply);
        error = result == -1 ? errno : 0;
        call_result("MsgReply", result, error);
    }
}

static void watchdog_exit(int signal_number)
{
    static const char armed[] = "event=watchdog_exit timer_armed=1\n";
    static const char unarmed[] = "event=watchdog_exit timer_armed=0\n";
    (void)signal_number;
    if (timer_armed) {
        (void)write(STDERR_FILENO, armed, sizeof armed - 1);
    } else {
        (void)write(STDERR_FILENO, unarmed, sizeof unarmed - 1);
    }
    _exit(124);
}

static int exchange(const char *service_id, int coid, const char *instance)
{
    struct request request;
    struct reply reply;
    struct reply expected;
    struct timespec started, ended;
    const struct timespec deadline = { .tv_sec = 1, .tv_nsec = 0 };
    init_reply_header(&expected, service_id);
    if (make_token(request.nonce) == -1) {
        return INCOMPLETE;
    }
    memcpy(expected.instance, instance, sizeof expected.instance);
    memcpy(expected.nonce, request.nonce, sizeof expected.nonce);
    memset(&reply, 0xff, sizeof reply);
    printf("event=message_begin version=%s service=%s instance=%s nonce=%s timeout_ms=1000\n",
           version, service_id, instance, request.nonce);
    if (clock_gettime(CLOCK_MONOTONIC, &started) == -1) {
        call_result("clock_gettime", -1, errno);
        return INCOMPLETE;
    }
    int arm = timer_timeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                            NULL, &deadline, NULL);
    if (arm == -1) {
        call_result("timer_timeout", arm, errno);
        return INCOMPLETE;
    }
    timer_armed = 1;
    long status = MsgSend(coid, &request, sizeof request, &reply, sizeof reply);
    int error = status == -1 ? errno : 0;
    timer_armed = 0;
    int clock_result = clock_gettime(CLOCK_MONOTONIC, &ended);
    int clock_error = clock_result == -1 ? errno : 0;
    call_result("timer_timeout", arm, 0);
    call_result("MsgSend", status, error);
    if (clock_result == -1) {
        call_result("clock_gettime", clock_result, clock_error);
        return INCOMPLETE;
    }
    long long elapsed_ns = (long long)(ended.tv_sec - started.tv_sec) * 1000000000LL +
                           (ended.tv_nsec - started.tv_nsec);
    printf("event=message_end elapsed_ns=%lld\n", elapsed_ns);
    if (status == -1 && error == ETIMEDOUT) {
        return MESSAGE_TIMEOUT;
    }
    if (status != 0) {
        return INCOMPLETE;
    }
    const unsigned char *bytes = (const unsigned char *)&reply;
    printf("event=reply bytes_hex=");
    for (size_t i = 0; i < sizeof reply; ++i) {
        printf("%02x", (unsigned)bytes[i]);
    }
    int verified = memcmp(&reply, &expected, sizeof reply) == 0;
    printf(" verified=%d nonce=%s instance=%s\n", verified, request.nonce, instance);
    return verified ? 0 : INCOMPLETE;
}

static int probe(const char *service_id, pid_t pid, int chid, unsigned long type,
                 const char *instance, int attach_only)
{
    struct sigaction action = { .sa_handler = watchdog_exit };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) == -1) {
        call_result("sigaction", -1, errno);
        return INCOMPLETE;
    }
    printf("event=gated pid=%ld uid=%lu euid=%lu gid=%lu egid=%lu service=%s target_pid=%ld "
           "chid=%d type=%lu instance=%s attach_only=%d\n",
           (long)getpid(), (unsigned long)getuid(), (unsigned long)geteuid(),
           (unsigned long)getgid(), (unsigned long)getegid(), service_id, (long)pid, chid,
           type, instance, attach_only);
    if (getchar() != '\n') {
        puts("event=gate_closed");
        return INCOMPLETE;
    }
    int coid = ConnectAttach(0, pid, chid, _NTO_SIDE_CHANNEL, 0);
    int error = coid == -1 ? errno : 0;
    call_result("ConnectAttach", coid, error);
    if (coid == -1) {
        return error == EPERM ? ATTACH_DENIED : INCOMPLETE;
    }
    struct _server_info info;
    int actual = ConnectServerInfo(0, coid, &info);
    error = actual == -1 ? errno : 0;
    call_result("ConnectServerInfo", actual, error);
    int result = INCOMPLETE;
    if (actual != -1) {
        int verified = actual == coid && !(info.flags & _NTO_COF_DEAD) &&
                       info.pid == pid && info.chid == chid && info.type_id == type;
        printf("event=endpoint coid=%d pid=%ld chid=%d type=%lu flags=%#x verified=%d\n",
               coid, (long)info.pid, info.chid, (unsigned long)info.type_id,
               (unsigned)(unsigned short)info.flags, verified);
        if (verified) {
            result = attach_only ? 0 : exchange(service_id, coid, instance);
        }
    }
    int detached = ConnectDetach(coid);
    error = detached == -1 ? errno : 0;
    call_result("ConnectDetach", detached, error);
    return detached == -1 ? INCOMPLETE : result;
}

static int number(const char *text, unsigned long maximum, unsigned long *value)
{
    char *end;
    if (text[0] < '0' || text[0] > '9') {
        return 0;
    }
    errno = 0;
    *value = strtoul(text, &end, 10);
    return errno == 0 && *end == '\0' && *value <= maximum;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *service_id = "status";
    int idx = 1;
    if (argc >= 3 && strcmp(argv[1], "--service") == 0) {
        if (!valid_service(argv[2])) {
            fputs("usage: pd-status [--service status|control] serve | no-reply | "
                  "probe PID CHID TYPE_ID INSTANCE [attach-only]\n", stderr);
            return INCOMPLETE;
        }
        service_id = argv[2];
        idx = 3;
    }
    int rem = argc - idx;
    if (rem == 1 && strcmp(argv[idx], "serve") == 0) {
        return serve(service_id, 0);
    }
    if (rem == 1 && strcmp(argv[idx], "no-reply") == 0) {
        return serve(service_id, 1);
    }
    unsigned long pid, chid, type;
    if ((rem == 5 || (rem == 6 && strcmp(argv[idx + 5], "attach-only") == 0)) &&
        strcmp(argv[idx], "probe") == 0 &&
        number(argv[idx + 1], INT_MAX, &pid) && pid > 0 &&
        number(argv[idx + 2], INT_MAX, &chid) &&
        number(argv[idx + 3], 0xffffffffUL, &type) && type > 0 &&
        strlen(argv[idx + 4]) == TOKEN_SIZE - 1 && strspn(argv[idx + 4], hex) == TOKEN_SIZE - 1) {
        return probe(service_id, (pid_t)pid, (int)chid, type, argv[idx + 4], rem == 6);
    }
    fputs("usage: pd-status [--service status|control] serve | no-reply | "
          "probe PID CHID TYPE_ID INSTANCE [attach-only]\n", stderr);
    return INCOMPLETE;
}
