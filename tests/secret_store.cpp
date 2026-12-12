// openkal.secret on Linux (0.27.4, openkal 0.26.2): what the conformance suite
// cannot arrange, because it runs in the environment it is given --- a session
// with no bus, a bus with no Secret Service, a collection that is locked or not
// yet made, a service that does not answer, a bus at an abstract address. Each
// is made here: a private bus (a configuration with no service to activate) and
// a scratch gnome-keyring whose files are in a directory of this test's. Nothing
// reaches the user's own bus or keyring.
//
// The bus's address is part of the environment a program starts with (env.cpp:
// the set does not change while it runs), so every operation is made by a copy
// of this program started with the environment each case needs.
#include <cerrno>
#include <cstddef>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>
import openkal.types;
import openkal.env;
import openkal.secret;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {

const char kService[] = "openkal-linux-test";

// --- the copies ---------------------------------------------------------------------

int open_and_close() {
    kal_secret_store s{};
    const int rc = kal_secret_open(&s);
    if (rc == kal_ok) kal::secret::close(s);
    return rc;
}

// put, get, replace, get, remove, get: 0 when each answered as it should, else
// the step (10 + n) that did not.
int round_trip() {
    kal_secret_store s{};
    if (const int rc = kal_secret_open(&s); rc != kal_ok) return rc;
    const char acct[] = "round-trip";
    char buf[64];
    int step = 0;
    auto fail = [&](int n) { step = 10 + n; };
    if (kal_secret_put(s, kService, sizeof kService - 1, acct, sizeof acct - 1, "one", 3) != kal_ok) fail(1);
    else if (kal_secret_get(s, kService, sizeof kService - 1, acct, sizeof acct - 1, buf, sizeof buf) != 3 ||
             std::memcmp(buf, "one", 3) != 0) fail(2);
    else if (kal_secret_put(s, kService, sizeof kService - 1, acct, sizeof acct - 1, "second", 6) != kal_ok) fail(3);
    else if (kal_secret_get(s, kService, sizeof kService - 1, acct, sizeof acct - 1, buf, sizeof buf) != 6 ||
             std::memcmp(buf, "second", 6) != 0) fail(4);
    else if (kal_secret_remove(s, kService, sizeof kService - 1, acct, sizeof acct - 1) != kal_ok) fail(5);
    else if (kal_secret_get(s, kService, sizeof kService - 1, acct, sizeof acct - 1, buf, sizeof buf) != -kal_err_not_found) fail(6);
    kal::secret::close(s);
    return step;
}

// The secret another tool reads: put and left for the parent to look up.
int put_for_lookup(std::vector<std::string> args) {
    kal_secret_store s{};
    if (const int rc = kal_secret_open(&s); rc != kal_ok) return rc;
    const std::string acct = args.empty() ? "lookup" : args[0];
    const int rc = kal_secret_put(s, kService, sizeof kService - 1, acct.data(), acct.size(), "looked-up", 9);
    kal::secret::close(s);
    return rc;
}

// The secret another tool stored, read here: the bytes, on standard output.
int get_for_check(std::vector<std::string> args) {
    kal_secret_store s{};
    if (const int rc = kal_secret_open(&s); rc != kal_ok) return rc;
    const std::string acct = args.empty() ? "stored-elsewhere" : args[0];
    char buf[256];
    const kal_intptr n = kal_secret_get(s, kService, sizeof kService - 1, acct.data(), acct.size(), buf, sizeof buf);
    kal::secret::close(s);
    if (n < 0) return static_cast<int>(-n);
    std::fwrite(buf, 1, static_cast<std::size_t>(n), stdout);
    std::fflush(stdout);
    return 0;
}

// --- the parent's environment ------------------------------------------------------------

std::string self_image() {
    char self[4096];
    const kal_intptr n = kal_env_image(self, sizeof self - 1);
    if (n <= 0 || self[0] != '/') return {};
    return std::string(self, static_cast<std::size_t>(n));
}

std::string on_path(const char* name) {
    const char* path = std::getenv("PATH");
    std::string all = path ? path : "/usr/bin:/bin";
    std::size_t at = 0;
    while (at <= all.size()) {
        const std::size_t end = all.find(':', at);
        const std::string dir = all.substr(at, end == std::string::npos ? std::string::npos : end - at);
        const std::string candidate = dir + "/" + name;
        if (!dir.empty() && ::access(candidate.c_str(), X_OK) == 0) return candidate;
        if (end == std::string::npos) break;
        at = end + 1;
    }
    return {};
}

// A copy of this program as the child `mode', with exactly `env': its exit
// status, and what it wrote.
struct result { int status; std::string out; };

result run_copy(const char* mode, const std::vector<std::string>& env, const std::vector<std::string>& extra = {}) {
    std::vector<std::string> command = child_command(mode);
    for (const auto& a : extra) command.push_back(a);
    std::vector<char*> argv, envp;
    for (auto& a : command) argv.push_back(a.data());
    argv.push_back(nullptr);
    std::vector<std::string> e = env;
    for (auto& v : e) envp.push_back(v.data());
    envp.push_back(nullptr);
    int pipefd[2];
    if (::pipe(pipefd) != 0) return { -1, {} };
    const std::string self = self_image();
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::dup2(pipefd[1], 1);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        ::execve(self.c_str(), argv.data(), envp.data());
        ::_exit(93);
    }
    ::close(pipefd[1]);
    std::string out;
    char buf[512];
    for (;;) {
        const ssize_t n = ::read(pipefd[0], buf, sizeof buf);
        if (n <= 0) break;
        out.append(buf, static_cast<std::size_t>(n));
    }
    ::close(pipefd[0]);
    int st = 0;
    ::waitpid(pid, &st, 0);
    return { WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st), out };
}

// A program started in the background with `env', stdin from `input' (or
// nothing), killed when the scope ends.
struct daemon_process {
    pid_t pid = -1;
    daemon_process() = default;
    daemon_process(const std::vector<std::string>& command, const std::vector<std::string>& env, const std::string& input = {}) {
        std::vector<std::string> c = command, e = env;
        std::vector<char*> argv, envp;
        for (auto& a : c) argv.push_back(a.data());
        argv.push_back(nullptr);
        for (auto& v : e) envp.push_back(v.data());
        envp.push_back(nullptr);
        int in[2];
        if (::pipe(in) != 0) return;
        pid = ::fork();
        if (pid == 0) {
            ::dup2(in[0], 0);
            ::close(in[0]); ::close(in[1]);
            const int null = ::open("/dev/null", O_WRONLY);
            if (null >= 0) { ::dup2(null, 1); ::dup2(null, 2); }
            ::setsid();
            ::execve(argv[0], argv.data(), envp.data());
            ::_exit(93);
        }
        ::close(in[0]);
        if (!input.empty()) { const ssize_t w = ::write(in[1], input.data(), input.size()); (void)w; }
        ::close(in[1]);
    }
    daemon_process(const daemon_process&) = delete;
    daemon_process& operator=(daemon_process&& o) noexcept { stop(); pid = o.pid; o.pid = -1; return *this; }
    void stop() {
        if (pid <= 0) return;
        ::kill(pid, SIGTERM);
        int st = 0;
        for (int i = 0; i < 50; ++i) {
            if (::waitpid(pid, &st, WNOHANG) == pid) { pid = -1; return; }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        ::kill(pid, SIGKILL);
        ::waitpid(pid, &st, 0);
        pid = -1;
    }
    ~daemon_process() { stop(); }
};

// A directory of this test's, and the bus and keyring kept in it.
struct scratch {
    std::string dir;
    std::string dbus_daemon = on_path("dbus-daemon");
    std::string keyring_daemon = on_path("gnome-keyring-daemon");
    daemon_process bus, keyring;
    std::string address;

    scratch() {
        char t[] = "/tmp/okl-secret-XXXXXX";
        if (::mkdtemp(t)) dir = t;
        for (const char* sub : { "/home", "/data", "/run" }) ::mkdir((dir + sub).c_str(), 0700);
    }
    ~scratch() {
        keyring.stop();
        bus.stop();
        if (!dir.empty()) { const std::string rm = "rm -rf '" + dir + "'"; const int r = std::system(rm.c_str()); (void)r; }
    }
    bool tools() const { return !dir.empty() && !dbus_daemon.empty() && !keyring_daemon.empty(); }

    // A bus that activates nothing: the service is there only when started here.
    bool start_bus(bool abstract = false) {
        address = abstract ? "unix:abstract=" + dir.substr(5) + "-bus" : "unix:path=" + dir + "/run/bus";
        const std::string config = dir + "/bus.conf";
        FILE* f = std::fopen(config.c_str(), "w");
        if (!f) return false;
        std::fprintf(f,
                     "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\"\n"
                     " \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n"
                     "<busconfig><type>session</type><listen>%s</listen><auth>EXTERNAL</auth>\n"
                     "<policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>"
                     "<allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>\n",
                     address.c_str());
        std::fclose(f);
        bus = daemon_process({ dbus_daemon, "--nofork", "--config-file=" + config }, base_env());
        for (int i = 0; i < 100; ++i) {
            if (listening()) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }
    // Whether the bus takes a connection yet.
    bool listening() const {
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        socklen_t len = sizeof a;
        if (address.rfind("unix:path=", 0) == 0) {
            std::snprintf(a.sun_path, sizeof a.sun_path, "%s", address.c_str() + 10);
        } else {
            const std::string name = address.substr(14);
            a.sun_path[0] = '\0';
            std::memcpy(a.sun_path + 1, name.data(), name.size());
            len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + name.size());
        }
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        const bool ok = ::connect(fd, reinterpret_cast<sockaddr*>(&a), len) == 0;
        ::close(fd);
        return ok;
    }
    std::vector<std::string> base_env() const {
        return { "HOME=" + dir + "/home", "XDG_DATA_HOME=" + dir + "/data", "XDG_RUNTIME_DIR=" + dir + "/run",
                 "PATH=/usr/bin:/bin" };
    }
    std::vector<std::string> client_env() const {
        auto e = base_env();
        e.push_back("DBUS_SESSION_BUS_ADDRESS=" + address);
        return e;
    }
    int open_rc() { return run_copy("open", client_env()).status; }

    // The service, its login collection made and unlocked with a password on
    // its standard input --- or, with `unlock' false, made with no collection.
    bool start_keyring(bool unlock) {
        auto env = base_env();
        env.push_back("DBUS_SESSION_BUS_ADDRESS=" + address);
        std::vector<std::string> command{ keyring_daemon, "--foreground", "--components=secrets" };
        if (unlock) command.push_back("--unlock");
        keyring = daemon_process(command, env, unlock ? "scratch-password" : "");
        // Registered when an open no longer answers that there is no service.
        for (int i = 0; i < 100; ++i) {
            if (open_rc() != kal_err_not_found) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return false;
    }

    // The collection locked, through the bus's own client.
    bool lock_collection() {
        const std::string send = on_path("dbus-send");
        if (send.empty()) return false;
        const std::string cmd = "'" + send + "' --bus='" + address +
                                "' --dest=org.freedesktop.secrets --print-reply /org/freedesktop/secrets "
                                "org.freedesktop.Secret.Service.Lock "
                                "array:objpath:/org/freedesktop/secrets/collection/login > /dev/null 2>&1";
        return std::system(cmd.c_str()) == 0;
    }
};

// A listener that takes a connection and never answers.
struct silent_listener {
    int fd = -1;
    std::string address;
    std::thread acceptor;
    explicit silent_listener(const std::string& dir) {
        const std::string path = dir + "/run/silent";
        fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        std::snprintf(a.sun_path, sizeof a.sun_path, "%s", path.c_str());
        if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(fd, 4) != 0) return;
        address = "unix:path=" + path;
        acceptor = std::thread([this] {
            std::vector<int> held;
            for (;;) {
                const int c = ::accept(fd, nullptr, nullptr);
                if (c < 0) break;
                held.push_back(c);   // kept open, never read and never answered
            }
            for (int c : held) ::close(c);
        });
    }
    ~silent_listener() {
        if (fd >= 0) { ::shutdown(fd, SHUT_RDWR); ::close(fd); }
        if (acceptor.joinable()) acceptor.join();
    }
};

}  // namespace

child open_child{"open", [](std::vector<std::string>) { return open_and_close(); }};
child round_trip_child{"round-trip", [](std::vector<std::string>) { return round_trip(); }};
child put_child{"put-for-lookup", [](std::vector<std::string> args) { return put_for_lookup(std::move(args)); }};
child get_child{"get-for-check", [](std::vector<std::string> args) { return get_for_check(std::move(args)); }};

UTest secret_store_test{"secret_store", [] {
    scratch s;
    if (self_image().empty()) { fail("the program's own image is named"); return; }
    if (!s.tools())
        skip("dbus-daemon and gnome-keyring-daemon are needed to make a private bus and a scratch keyring "
             "(CI installs both)");

    // No bus: neither the variable nor a socket where the user bus would be.
    {
        const auto env = s.base_env();
        expect(eq(run_copy("open", env).status, static_cast<int>(kal_err_not_found)))
            << "a session with no bus has no store (kal_err_not_found)";
        auto named = env;
        named.push_back("DBUS_SESSION_BUS_ADDRESS=unix:path=" + s.dir + "/run/nothing-here");
        expect(eq(run_copy("open", named).status, static_cast<int>(kal_err_not_found)))
            << "a bus address where nothing listens is no store";
        auto tcp = env;
        tcp.push_back("DBUS_SESSION_BUS_ADDRESS=tcp:host=127.0.0.1,port=9");
        expect(eq(run_copy("open", tcp).status, static_cast<int>(kal_err_not_found)))
            << "a bus reached only by a transport this client does not speak is no store";
    }

    // A service that takes the connection and never answers: the bound ends it.
    {
        silent_listener silent(s.dir);
        auto env = s.base_env();
        env.push_back("DBUS_SESSION_BUS_ADDRESS=" + silent.address);
        const auto t0 = std::chrono::steady_clock::now();
        const int rc = run_copy("open", env).status;
        const auto waited = std::chrono::steady_clock::now() - t0;
        expect(eq(rc, static_cast<int>(kal_err_again))) << "a bus that does not answer is kal_err_again";
        expect(waited < std::chrono::seconds(20)) << "and the wait is bounded";
    }

    // A bus with no Secret Service on it.
    expect(s.start_bus()) << "a private bus is started";
    expect(eq(s.open_rc(), static_cast<int>(kal_err_not_found)))
        << "a bus with no Secret Service has no store (kal_err_not_found)";

    // The service with no collection yet: making one would ask for a password.
    expect(s.start_keyring(false)) << "a scratch Secret Service with no collection is started";
    expect(eq(s.open_rc(), static_cast<int>(kal_err_again)))
        << "a service with no default collection is kal_err_again: making one asks the user";
    s.keyring.stop();

    // The service with its login collection, unlocked.
    {
        const std::string data = s.dir + "/data/keyrings";
        const std::string rm = "rm -rf '" + data + "'";
        const int r = std::system(rm.c_str()); (void)r;
    }
    expect(s.start_keyring(true)) << "a scratch Secret Service with an unlocked login collection is started";
    expect(eq(s.open_rc(), static_cast<int>(kal_ok))) << "its store opens";
    expect(eq(run_copy("round-trip", s.client_env()).status, 0)) << "a secret is put, replaced, got and removed";

    // Locked: the store is there and needs the user's password.
    expect(s.lock_collection()) << "the collection is locked through the bus";
    expect(eq(s.open_rc(), static_cast<int>(kal_err_again))) << "a locked collection is kal_err_again, and no prompt is shown";
    s.keyring.stop();
    s.bus.stop();

    // A bus at an abstract address, with the service on it.
    {
        const std::string rm = "rm -rf '" + s.dir + "/data/keyrings'";
        const int r = std::system(rm.c_str()); (void)r;
    }
    expect(s.start_bus(true)) << "a private bus at an abstract address is started";
    expect(s.start_keyring(true)) << "the service is started on it";
    expect(eq(run_copy("round-trip", s.client_env()).status, 0)) << "a store is reached at an abstract address";

    // The attributes are the ones other clients look the pair up by: libsecret's
    // tool finds what this put, and this finds what that tool stored.
    if (const std::string tool = on_path("secret-tool"); !tool.empty()) {
        expect(eq(run_copy("put-for-lookup", s.client_env(), { "lookup" }).status, 0)) << "a secret is put for another tool";
        const std::string cmd = "env -i DBUS_SESSION_BUS_ADDRESS='" + s.address + "' '" + tool +
                                "' lookup service " + kService + " username lookup";
        FILE* p = ::popen(cmd.c_str(), "r");
        std::string out;
        if (p) { char b[128]; size_t n; while ((n = std::fread(b, 1, sizeof b, p)) > 0) out.append(b, n); ::pclose(p); }
        expect(eq(out, std::string("looked-up"))) << "libsecret's tool finds it under the attributes service and username";
        const std::string store = "printf stored-by-tool | env -i DBUS_SESSION_BUS_ADDRESS='" + s.address + "' '" + tool +
                                  "' store --label=t service " + kService + " username stored-elsewhere";
        expect(eq(std::system(store.c_str()), 0)) << "libsecret's tool stores a secret";
        const auto got = run_copy("get-for-check", s.client_env(), { "stored-elsewhere" });
        expect(eq(got.status, 0)) << "a secret another client stored under the pair is read";
        expect(eq(got.out, std::string("stored-by-tool"))) << "and it is the bytes that client stored";
    } else {
        skip("secret-tool (libsecret-tools) compares the attributes with libsecret's; CI installs it");
    }

}};
