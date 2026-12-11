#include <jni.h>
#include <string>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <cstring>
#include <cerrno>

extern "C" {
#if defined(__aarch64__)
long thunder_svc_faccessat(int dirfd, const char *pathname, int mode, int flags);
long thunder_svc_openat(int dirfd, const char *pathname, int flags, int mode);
long thunder_svc_read(int fd, void *buf, size_t count);
long thunder_svc_close(int fd);
long thunder_svc_readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz);
long thunder_svc_prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4, unsigned long arg5);
uint64_t thunder_read_cntvct(void);
#endif
}

static bool check_svc_path_exists(const char* path, int* out_errno) {
#if defined(__aarch64__)
    long rc = thunder_svc_faccessat(AT_FDCWD, path, F_OK, 0);
    if (rc == 0) {
        *out_errno = 0;
        return true;
    }
    *out_errno = (int)(-rc);
    return false;
#else
    if (access(path, F_OK) == 0) {
        *out_errno = 0;
        return true;
    }
    *out_errno = errno;
    return false;
#endif
}

static bool probe_frida_dbus_port(int port) {
    int sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (sock < 0) return false;
    struct sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_aton("127.0.0.1", &sa.sin_addr);
    connect(sock, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa));

    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(sock, &wfds);
    struct timeval tv{0, 40000};
    bool detected = false;
    if (select(sock + 1, nullptr, &wfds, nullptr, &tv) > 0) {
        const char auth[] = "\x00AUTH\r\n";
        send(sock, auth, sizeof(auth) - 1, 0);
        char buf[64]{};
        tv.tv_usec = 40000;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        if (select(sock + 1, &rfds, nullptr, nullptr, &tv) > 0) {
            ssize_t n = recv(sock, buf, sizeof(buf) - 1, 0);
            if (n > 0 && strstr(buf, "REJECTED") != nullptr) {
                detected = true;
            }
        }
    }
    close(sock);
    return detected;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_thunder_detector_ThunderDetector_nativeRunKernelProbe(JNIEnv* env, jobject /*thiz*/) {
    std::string report;

    // 1. KernelSU / SusFS prctl magic oracle
#if defined(__aarch64__)
    unsigned int ksu_version = 0;
    long ksu_magic = thunder_svc_prctl(0xDEADBEEF, 2, reinterpret_cast<unsigned long>(&ksu_version), 0, 0);
    if (ksu_magic == 0xDEADBEEF || ksu_version > 0) {
        report += "DETECTED|svc_prctl_ksu|KSU_MAGIC_MATCH;";
    } else {
        report += "CLEAN|svc_prctl_ksu|EINVAL;";
    }
#else
    report += "SKIPPED|svc_prctl_ksu|NON_ARM64_ABI;";
#endif

    // 2. Direct SVC #0 su & /data/adb side-channel oracle
    const char* rootPaths[] = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/debug_ramdisk/su",
        "/data/adb/ksu", "/data/adb/ap", "/data/adb/magisk"
    };
    for (const char* p : rootPaths) {
        int err = 0;
        bool exists = check_svc_path_exists(p, &err);
        if (exists) {
            report += std::string("DETECTED|svc_path|") + p + ";";
        } else if (err == EACCES && strstr(p, "/data/adb/") != nullptr) {
            report += std::string("DETECTED|svc_eacces_oracle|") + p + ";";
        }
    }

    // 3. Frida D-Bus ports 27042..27045
    bool fridaPort = false;
    for (int port = 27042; port <= 27045; ++port) {
        if (probe_frida_dbus_port(port)) {
            fridaPort = true;
            break;
        }
    }
    report += fridaPort ? "DETECTED|frida_dbus|PORT_ACTIVE;" : "CLEAN|frida_dbus|NONE;";

    // 4. Frida threads in /proc/self/task/*/comm
    DIR* taskDir = opendir("/proc/self/task");
    if (taskDir) {
        struct dirent* ent;
        bool fridaThread = false;
        while ((ent = readdir(taskDir)) != nullptr) {
            if (ent->d_name[0] == '.') continue;
            std::string commPath = std::string("/proc/self/task/") + ent->d_name + "/comm";
            int fd = open(commPath.c_str(), O_RDONLY);
            if (fd >= 0) {
                char name[64]{};
                read(fd, name, sizeof(name) - 1);
                close(fd);
                if (strstr(name, "gum-js-loop") || strstr(name, "gmain") || strstr(name, "linjector")) {
                    fridaThread = true;
                }
            }
        }
        closedir(taskDir);
        report += fridaThread ? "DETECTED|frida_threads|GUM_FOUND;" : "CLEAN|frida_threads|NONE;";
    } else {
        report += "ERROR|frida_threads|OPENDIR_EACCES;";
    }

    // 5. SELinux blocking & enforcing check via raw SVC #0
    int selinuxErr = 0;
    bool canReadPolicy = check_svc_path_exists("/sys/fs/selinux/policy", &selinuxErr);
    if (!canReadPolicy && selinuxErr == EACCES) {
        report += "CLEAN|selinux_avc_blocking|EACCES_ENFORCED;";
    } else if (canReadPolicy) {
        report += "DETECTED|selinux_avc_blocking|POLICY_READABLE_BYPASS;";
    } else {
        report += "ERROR|selinux_avc_blocking|UNEXPECTED_ERRNO;";
    }

    // 6. ARM64 libc.so openat prologue inline-hook verification (LDR X16; BR X16 = 0x58000050)
#if defined(__aarch64__)
    void* openatPtr = dlsym(RTLD_DEFAULT, "openat");
    if (openatPtr) {
        uint32_t firstInstr = *reinterpret_cast<uint32_t*>(openatPtr);
        if ((firstInstr & 0xFF00001F) == 0x58000010 || firstInstr == 0xD61F0200) {
            report += "DETECTED|libc_inline_hook|TRAMPOLINE_FOUND;";
        } else {
            report += "CLEAN|libc_inline_hook|PROLOGUE_VALID;";
        }
    }
#endif

    return env->NewStringUTF(report.c_str());
}
