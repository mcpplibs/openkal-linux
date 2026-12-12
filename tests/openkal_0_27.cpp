// What openkal-linux 0.27.5 does for openkal 0.26.3, as this kernel does it.
//
// A UNIT IN THE TERMINAL'S FOREGROUND (clause 7.20): a program started into a
// unit of its own with KAL_SPAWN_FOREGROUND holds the foreground of its terminal
// from its first instruction, and the starter takes it back once it has ended;
// a foreground is never taken from a group that still has a member. Observed on
// a pseudo-terminal that is the controlling terminal of a session this test
// makes, because the suite has no terminal to give.
//
// A MESSAGE LINK ACROSS A START (clause 7.22; openkal.channel until openkal 0.27):
// one end placed where a stream goes is taken back by the started program as the
// link it is, and a stream sent on it reaches that program, which answers through it.
//
// A PROGRAM WITHOUT A CONTROLLING TERMINAL (clause 7.21): it leads a session of
// its own and cannot open the terminal by name; a terminal among its streams, a
// foreground asked for beside it, and a unit that exists are refused.
#include <cstring>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
import openkal.types;
import openkal.env;
import openkal.fs;
import openkal.process;
import openkal.stream;
import openkal.link;
import openkal.version;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

namespace {
char g_self[4096];

kal_dir root() {
    for (kal_uintptr i = 0; i < kal_fs_preopen_count(); ++i) {
        kal_dir d{}; char n[8]; kal_uintptr l = 0;
        if (kal_fs_preopen(i, &d, n, sizeof n, &l) == kal_ok && l == 1 && n[0] == '/') return d;
    }
    return kal_dir{};
}

bool name_self() {
    const kal_intptr n = kal_env_image(g_self, sizeof g_self - 1);
    if (n <= 0 || g_self[0] != '/') return false;
    g_self[n] = 0;
    return true;
}

// Starts this program as the child `role', with `flags', in `unit' (null: none)
// and with the given streams; `spawned' is what the start answered.
int start(const char* role, kal_uintptr flags, kal_job* unit, const kal_spawn_streams* streams,
          kal_process& out) {
    const std::vector<std::string> command = child_command(role);
    std::vector<const char*> args;
    std::vector<kal_uintptr> lens;
    for (const auto& a : command) { args.push_back(a.c_str()); lens.push_back(a.size()); }
    const kal_dir r = root();
    const kal_spawn how{ r, r, unit, nullptr, 0, flags };
    return kal_process_spawn(&how, g_self + 1, std::strlen(g_self + 1), args.data(), lens.data(),
                             args.size(), nullptr, nullptr, 0, streams, &out);
}

int finish(kal_process p) {
    int status = -1, terminated = 0;
    kal_process_wait(p, &status, &terminated);
    kal::process::close(p);
    return terminated ? -1 : status;
}

constexpr kal_uintptr kNulls = (kal::process::null_in_flag | kal::process::null_out_flag
                                | kal::process::null_err_flag).bits;
}  // namespace

// Holds the foreground of its terminal, or says it does not.
child fg_holder{"fg-holder", [](std::vector<std::string>) {
    return ::tcgetpgrp(0) == ::getpgrp() ? 0 : 3;
}};

// Waits to be ended: a unit with a member still running.
child fg_lingers{"fg-lingers", [](std::vector<std::string>) {
    for (;;) ::pause();
    return 0;
}};

// THE STARTER, run as the leader of a session whose controlling terminal is a
// pseudo-terminal: what a shell does, through openkal. Each failure has its code.
child fg_driver{"fg-driver", [](std::vector<std::string>) {
    if (!name_self()) return 10;
    if (::tcgetpgrp(0) != ::getpgrp()) return 11;   // the session's group holds it
    kal_job unit{};
    kal_process p{};
    if (start("fg-holder", kal::process::foreground_flag.bits, &unit, nullptr, p) != kal_ok) return 12;
    if (finish(p) != 0) return 13;                 // it held the foreground
    if (::tcgetpgrp(0) == ::getpgrp()) return 14;   // and it was not given back by itself
    if (kal_process_job_foreground(kal_stream{0}, nullptr) != kal_ok) return 15;
    if (::tcgetpgrp(0) != ::getpgrp()) return 16;   // taken back
    kal::process::close(unit);

    // Given to a unit with a running member, it is not taken back from it.
    kal_job running{};
    kal_process q{};
    if (start("fg-lingers", kNulls, &running, nullptr, q) != kal_ok) return 17;
    if (kal_process_job_foreground(kal_stream{0}, &running) != kal_ok) return 18;
    if (::tcgetpgrp(0) != static_cast<pid_t>(running.h)) return 19;
    if (kal_process_job_foreground(kal_stream{0}, nullptr) != kal_err_permission) return 20;
    // Nor given on by a program that does not hold it.
    kal_job other{};
    if (kal_process_job_foreground(kal_stream{0}, &other) != kal_err_permission) return 21;
    kal_process_job_terminate(running);
    finish(q);
    if (kal_process_job_foreground(kal_stream{0}, nullptr) != kal_ok) return 22;
    if (::tcgetpgrp(0) != ::getpgrp()) return 23;
    kal::process::close(running);
    return 0;
}};

// Without a controlling terminal: a session of its own, and no terminal by name.
child no_tty{"no-tty", [](std::vector<std::string>) {
    if (::getsid(0) != ::getpid()) return 31;
    const int fd = ::open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (fd >= 0) { ::close(fd); return 32; }
    return 0;
}};

// Takes its input as a message link, receives a stream with a message, and writes
// the answer through the stream it was given.
child channel_echo{"channel-echo", [](std::vector<std::string>) {
    const auto ch = kal::link::adopt(kal_stdin(), kal::link::messages_with_handles);
    if (ch.e != kal_ok) return 41;
    char buf[16];
    kal_handle got[1]{};
    kal_message m{ sizeof(kal_message), buf, sizeof buf, got, 1 };
    if (kal_link_receive(ch.l, &m) != kal_ok) return 42;
    if (m.len != 4 || m.count != 1 || got[0].kind != kal::kind::stream_owned) return 43;
    if (kal_stream_write(kal_stream_of(got[0]), "pong", 4) != 4) return 44;
    kal_close(got[0]);
    kal::link::close(ch.l);
    return 0;
}};

UTest openkal_0_27_test{"openkal_0_27", [] {
    if (!name_self()) { fail("the program's own image is named"); return; }
    expect((kal_props(kal::iface::process.bits) & kal::process::foreground.bits) != 0) << "KAL_PROCESS_PROP_FOREGROUND is claimed";
    expect((kal_props(kal::iface::process.bits) & kal::process::no_terminal.bits) != 0) << "KAL_PROCESS_PROP_NO_TERMINAL is claimed";

    // A session whose controlling terminal is a pseudo-terminal, led by the driver.
    const int master = ::posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0) { fail("a pseudo-terminal is made"); return; }
    const std::string slave = ::ptsname(master);
    const std::vector<std::string> command = child_command("fg-driver");
    const pid_t driver = ::fork();
    if (driver == 0) {
        ::setsid();
        const int t = ::open(slave.c_str(), O_RDWR);   // the session leader's first terminal: its own
        if (t < 0) ::_exit(90);
        ::ioctl(t, TIOCSCTTY, 0);   // where opening it does not make it so (BSD)
        ::dup2(t, 0); ::dup2(t, 1); ::dup2(t, 2);
        if (t > 2) ::close(t);
        std::vector<char*> argv;
        for (const auto& a : command) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execv(g_self, argv.data());
        ::_exit(91);
    }
    int ws = 0;
    ::waitpid(driver, &ws, 0);
    ::close(master);
    expect(WIFEXITED(ws) && WEXITSTATUS(ws) == 0)
        << "a unit holds the foreground from its start, is taken back once ended, and never from a running one"
        << " (the driver reported " << (WIFEXITED(ws) ? WEXITSTATUS(ws) : -1) << ")";

    // A channel across a start.
    {
        expect(kal::provides(kal::iface::link)) << "openkal.link is provided";
        expect((kal_props(kal::iface::process.bits) & kal::process::unit_held.bits) == 0)
            << "a unit is a process group here, which a member may leave: KAL_PROCESS_PROP_UNIT_HELD is not claimed";
        const auto pair = kal::link::pair(kal::link::messages_with_handles);
        expect(fatal(pair.e == kal_ok)) << "a pair is made";
        const kal_link a = pair.a, b = pair.b;
        const kal_spawn_streams given{ kal::link::stream_of(b), {0}, {0} };
        kal_process q{};
        expect(fatal(start("channel-echo", (kal::process::null_out_flag | kal::process::null_err_flag).bits,
                           nullptr, &given, q) == kal_ok)) << "a program is started with a link for its input";
        kal::link::close(b);
        kal_stream mine{}, theirs{};
        expect(fatal(kal_process_pipe(&mine, &theirs) == kal_ok));
        kal_handle sent{ kal::kind::stream_owned, theirs.h };
        kal_message m{ sizeof(kal_message), const_cast<char*>("ping"), 4, &sent, 1 };
        kal_uintptr wrote = 0;
        expect(kal_link_send(a, &m, &wrote) == kal_ok) << "a stream is sent to it on the link";
        kal::process::close_pipe(theirs);
        char answer[8] = {};
        const kal_intptr n = kal_stream_read(mine, answer, sizeof answer);
        expect(n == 4 && std::string(answer, 4) == "pong")
            << "the started program took its input as the link and answered through the stream it received";
        expect(finish(q) == 0) << "and it ended well";
        kal::process::close_pipe(mine);
        kal::link::close(a);
    }

    // Without a controlling terminal.
    kal_process p{};
    expect(start("no-tty", kal::process::no_terminal_flag.bits | kNulls, nullptr, nullptr, p) == kal_ok)
        << "a program is started without a controlling terminal";
    expect(finish(p) == 0) << "it leads a session of its own and cannot open the terminal by name";

    kal_job made{};
    expect(start("no-tty", kal::process::no_terminal_flag.bits | kNulls, &made, nullptr, p) == kal_ok
           && made.h != 0) << "it may form a new unit";
    if (made.h != 0) {
        finish(p);
        kal_job joined = made;
        kal_process q{};
        expect(start("no-tty", kal::process::no_terminal_flag.bits | kNulls, &joined, nullptr, q) == kal_err_invalid)
            << "and may not join one that exists";
        kal::process::close(made);
    }
    kal_job unit{};
    expect(start("no-tty", (kal::process::no_terminal_flag | kal::process::foreground_flag).bits | kNulls, &unit,
                 nullptr, p) == kal_err_invalid) << "nor hold a foreground";
    const int master2 = ::posix_openpt(O_RDWR | O_NOCTTY);
    if (master2 >= 0 && ::grantpt(master2) == 0 && ::unlockpt(master2) == 0) {
        const int t = ::open(::ptsname(master2), O_RDWR | O_NOCTTY | O_CLOEXEC);
        const kal_spawn_streams given{ kal_stream{static_cast<kal_uintptr>(t)}, {0}, {0} };
        expect(start("no-tty", kal::process::no_terminal_flag.bits
                                   | (kal::process::null_out_flag | kal::process::null_err_flag).bits,
                     nullptr, &given, p) == kal_err_invalid)
            << "nor be given a terminal among its streams";
        if (t >= 0) ::close(t);
        ::close(master2);
    }
    int ends[2] = { -1, -1 };
    if (::pipe(ends) == 0) {
        expect(kal_process_job_foreground(kal_stream{static_cast<kal_uintptr>(ends[0])}, nullptr) == kal_err_invalid)
            << "the foreground of a stream that is not a terminal is invalid";
        ::close(ends[0]); ::close(ends[1]);
    }
}};
