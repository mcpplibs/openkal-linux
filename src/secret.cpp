// openkal.secret on Linux --- the Secret Service, over the session bus.
//
// THE FACILITY IS A SERVICE ON A BUS, AND THIS FILE SPEAKS TO IT DIRECTLY.
// Linux keeps a user's secrets in whatever answers to `org.freedesktop.secrets'
// on the session bus: gnome-keyring, KWallet's service, KeePassXC. Their one
// interface is the Secret Service API over D-Bus. A C library's client
// (libdbus, sd-bus, libsecret) is not reachable from an implementation that sits
// beneath the C library (sys.h says why), and a loader that is one static
// program has none to load. So this is a client of its own: a socket, the
// authentication line, and the eleven calls below, marshalled by hand. It is
// what the system offers, spoken in the system's protocol; nothing of another
// system is reconstructed (clause 7.1).
//
// THE SESSION IS `plain'. The service offers to encrypt a secret on its way
// across the bus with a key agreed for the session. The bus is a socket of this
// user's, and a party able to read its messages is this user, who can open the
// unlocked collection itself; the agreement would protect the secret from
// nobody it is not already exposed to. Every client this ecosystem's programs
// are compared with (gh's among them) opens the session the same way.
//
// THE STORE IS THE DEFAULT COLLECTION. A secret a program keeps for its user
// belongs where that user's other secrets are, which is the collection the
// alias `default' names (`login', made and unlocked when the user logs in). A
// session with no default collection has nowhere yet to keep one: making it
// asks the user for a password, so it is kal_err_again. The service's `session'
// collection keeps secrets in memory until the service exits and is never the
// store this interface opens (secret.h: a store keeps a secret for a later
// session).
//
// NOTHING WAITS FOR A PERSON. A locked collection, a deletion or creation the
// service wants confirmed, and a collection still to be made all answer with a
// prompt object --- a question the client may choose to put to the user. This
// client never puts it: it dismisses the prompt and reports kal_err_again. A
// service that asks on its own (KeePassXC can confirm each access in its window)
// is not answered for: every exchange is bounded, and a reply that has not come
// within the bound is kal_err_again.
//
// A NAME IS TWO ATTRIBUTES. `service' and `username', the attributes gh's and
// Python's keyring libraries use for the same pair, so a secret this stores is
// the secret those tools look up under the same names. A secret is found by
// those two alone, whatever other attributes it carries; one is written with
// the generic schema's attribute beside them, as libsecret writes it.
#include "sys.h"
#include <openkal/secret.h>
#include <openkal/env.h>
#include <openkal/time.h>

namespace {

// --- names ---------------------------------------------------------------------

// UTF-8 text of 1 to 255 bytes with no control character (secret.h): the
// encoding checked whole --- no overlong form, no surrogate, nothing beyond
// U+10FFFF --- because the bus refuses a string that is not UTF-8, and a refusal
// there would be reported as the service's failure rather than the caller's.
bool admissible(const char* p, kal_uintptr n) {
    if (p == nullptr || n == 0 || n > KAL_SECRET_NAME_MAX) return false;
    kal_uintptr i = 0;
    while (i < n) {
        const unsigned c = static_cast<unsigned char>(p[i]);
        if (c < 0x20 || c == 0x7f) return false;
        if (c < 0x80) { ++i; continue; }
        unsigned need; okl_u32 cp, least;
        if (c >= 0xc2 && c <= 0xdf)      { need = 1; cp = c & 0x1f; least = 0x80; }
        else if (c >= 0xe0 && c <= 0xef) { need = 2; cp = c & 0x0f; least = 0x800; }
        else if (c >= 0xf0 && c <= 0xf4) { need = 3; cp = c & 0x07; least = 0x10000; }
        else return false;
        if (n - i - 1 < need) return false;
        for (unsigned k = 1; k <= need; ++k) {
            const unsigned d = static_cast<unsigned char>(p[i + k]);
            if ((d & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (d & 0x3f);
        }
        if (cp < least || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
        i += need + 1;
    }
    return true;
}

// Text the service is told is text: UTF-8 with no zero byte. The bytes are kept
// as they are either way; the content type is what a viewer of the collection
// is told about them.
bool is_text(const unsigned char* p, kal_uintptr n) {
    kal_uintptr i = 0;
    while (i < n) {
        const unsigned c = p[i];
        if (c == 0) return false;
        if (c < 0x80) { ++i; continue; }
        unsigned need = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc2 ? 1 : 9;
        if (need == 9 || c > 0xf4 || n - i - 1 < need) return false;
        for (unsigned k = 1; k <= need; ++k)
            if ((p[i + k] & 0xc0) != 0x80) return false;
        i += need + 1;
    }
    return true;
}

// What held a secret is overwritten through a volatile pointer, so that the
// writes are not discarded as stores to memory about to be released.
void wipe(void* p, okl_uptr n) {
    auto* b = static_cast<volatile unsigned char*>(p);
    for (okl_uptr i = 0; i < n; ++i) b[i] = 0;
}

bool same(const char* a, okl_uptr an, const char* b) {
    okl_uptr i = 0;
    for (; i < an; ++i) if (b[i] != a[i]) return false;
    return b[i] == '\0';
}

// --- the stores ------------------------------------------------------------------
//
// A store is a connection to the bus with a session open on it. Sixteen may be
// open at once in one process; a program keeps one open while it works, so the
// table is the size of what a program does rather than of what it could, and a
// seventeenth is kal_err_no_memory. The slots are static and never released, so
// a handle closed in one context while another uses it is found stale rather
// than read after it was freed (clause 6.6).
constexpr int       kSlots = 16;
constexpr okl_uptr  kPath  = 128;   // an object path the service gives; longer is kal_err_io
constexpr unsigned  kIndexBits = 5;
constexpr okl_uptr  kGenerationMask = sizeof(okl_uptr) == 8 ? 0xffffffffu : 0x7ffffffu;

struct slot {
    okl_u32 lock;          // 0 free, 1 held, 2 held and waited for
    okl_u32 generation;    // advanced at every close
    okl_u32 open;          // 1 a store is open in it, 2 one is being opened
    int     fd;
    okl_u32 serial;
    okl_u32 session_len, collection_len;
    char    session[kPath];
    char    collection[kPath];
};

slot g_slots[kSlots];

// A lock of the futex's three states. The wait is the process's own word
// (FUTEX_PRIVATE_FLAG), and an interrupted wait is simply waited again.
void acquire(okl_u32* w) {
    okl_u32 c = 0;
    if (__atomic_compare_exchange_n(w, &c, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    if (c != 2) c = __atomic_exchange_n(w, 2u, __ATOMIC_ACQUIRE);
    while (c != 0) {
        okl::sys(okl::nr_futex, reinterpret_cast<okl_long>(w), 128 /* FUTEX_WAIT_PRIVATE */, 2, 0, 0, 0);
        c = __atomic_exchange_n(w, 2u, __ATOMIC_ACQUIRE);
    }
}

void release(okl_u32* w) {
    if (__atomic_exchange_n(w, 0u, __ATOMIC_RELEASE) == 2)
        okl::sys(okl::nr_futex, reinterpret_cast<okl_long>(w), 129 /* FUTEX_WAKE_PRIVATE */, 1, 0, 0, 0);
}

kal_uintptr handle_of(int index, okl_u32 generation) {
    return (static_cast<kal_uintptr>(generation & kGenerationMask) << kIndexBits) |
           static_cast<kal_uintptr>(index + 1);
}

// The slot a handle names, held, or null for a handle that names no open store.
slot* held(kal_secret_store s) {
    const okl_uptr index = s.h & ((okl_uptr{1} << kIndexBits) - 1u);
    if (index == 0 || index > kSlots) return nullptr;
    slot* sl = &g_slots[index - 1];
    acquire(&sl->lock);
    if (sl->open != 1 || (sl->generation & kGenerationMask) != (s.h >> kIndexBits)) {
        release(&sl->lock);
        return nullptr;
    }
    return sl;
}

// --- the wire --------------------------------------------------------------------
//
// One mapping per operation: what is sent, then what is received. A message
// this client sends is a few hundred bytes and a secret (KAL_SECRET_MIN_CAPACITY
// is 1024); a reply is a secret or a list of paths. Both are overwritten and the
// mapping released when the operation returns, which is where a secret's bytes
// pass (secret.h: an implementation keeps no copy).
constexpr okl_uptr kOut = 16384;
constexpr okl_uptr kIn  = 65536;
constexpr okl_u64  kBoundNs = 5000000000ull;   // five seconds for one reply

struct wire {
    unsigned char* out = nullptr;
    unsigned char* in  = nullptr;
    okl_uptr held = 0;       // bytes of `in' received
    okl_uptr taken = 0;      // bytes of `in' consumed by messages already read
    okl_uptr high = 0;       // the most of `in' ever written, which is what is overwritten
    bool map() {
        const okl_long r = okl::mmap(0, static_cast<okl_long>(kOut + kIn), okl::prot_read | okl::prot_write,
                                     okl::map_private | okl::map_anonymous, -1, 0);
        if (okl::failed(r)) return false;
        out = reinterpret_cast<unsigned char*>(r);
        in = out + kOut;
        return true;
    }
    ~wire() {
        if (!out) return;
        wipe(out, kOut);
        wipe(in, high);
        okl::sys(okl::nr_munmap, reinterpret_cast<okl_long>(out), static_cast<okl_long>(kOut + kIn));
    }
};

// A message written from its first byte, so that alignment is the offset's.
struct writer {
    unsigned char* p;
    okl_uptr cap, n = 0;
    bool ok = true;
    void byte(unsigned v) { if (n < cap) p[n++] = static_cast<unsigned char>(v); else ok = false; }
    void pad(okl_uptr a) { while (n % a) byte(0); }
    void u32(okl_u32 v) { pad(4); for (int i = 0; i < 4; ++i) byte((v >> (8 * i)) & 0xff); }
    void at(okl_uptr where, okl_u32 v) { if (where + 4 <= cap) for (int i = 0; i < 4; ++i) p[where + i] = static_cast<unsigned char>((v >> (8 * i)) & 0xff); }
    void str(const char* s, okl_uptr len) { u32(static_cast<okl_u32>(len)); for (okl_uptr i = 0; i < len; ++i) byte(static_cast<unsigned char>(s[i])); byte(0); }
    void str(const char* s) { str(s, okl::length(s)); }
    void sig(const char* s) { const okl_uptr len = okl::length(s); byte(static_cast<unsigned>(len)); for (okl_uptr i = 0; i < len; ++i) byte(static_cast<unsigned char>(s[i])); byte(0); }
    void bytes(const void* d, okl_uptr len) { u32(static_cast<okl_u32>(len)); for (okl_uptr i = 0; i < len; ++i) byte(static_cast<const unsigned char*>(d)[i]); }
    // An array: its length is the bytes from the first element (after the
    // padding to the element's alignment) to the end of the last.
    struct array { okl_uptr length_at, first; };
    array open_array(okl_uptr element_alignment) { pad(4); const okl_uptr at = n; u32(0); pad(element_alignment); return { at, n }; }
    void close_array(array a) { at(a.length_at, static_cast<okl_u32>(n - a.first)); }
};

// A message received, read from its first byte.
struct reader {
    const unsigned char* p;
    okl_uptr n, i = 0;
    bool ok = true;
    bool need(okl_uptr k) { if (!ok || i > n || n - i < k) ok = false; return ok; }
    void align(okl_uptr a) { while (ok && i % a) { if (!need(1)) return; ++i; } }
    unsigned byte() { if (!need(1)) return 0; return p[i++]; }
    okl_u32 u32() { align(4); if (!need(4)) return 0; okl_u32 v = 0; for (int k = 0; k < 4; ++k) v |= static_cast<okl_u32>(p[i + k]) << (8 * k); i += 4; return v; }
    // A string or an object path, as a pointer into the message and a length.
    const char* str(okl_uptr& len) { len = u32(); if (!need(len + 1) || p[i + len] != 0) { ok = false; return nullptr; } const char* s = reinterpret_cast<const char*>(p + i); i += len + 1; return s; }
    const char* sig(okl_uptr& len) { len = byte(); if (!need(len + 1) || p[i + len] != 0) { ok = false; return nullptr; } const char* s = reinterpret_cast<const char*>(p + i); i += len + 1; return s; }
    const unsigned char* bytes(okl_uptr& len) { len = u32(); if (!need(len)) return nullptr; const unsigned char* b = p + i; i += len; return b; }
};

okl_uptr alignment_of(char c) {
    switch (c) {
        case 'y': case 'g': case 'v': return 1;
        case 'n': case 'q': return 2;
        case 'x': case 't': case 'd': case '(': case '{': return 8;
        default: return 4;
    }
}

// The end of the one complete type that begins at `s', or null.
const char* type_end(const char* s, int depth = 0) {
    if (depth > 64 || *s == '\0') return nullptr;
    switch (*s) {
        case 'a': return type_end(s + 1, depth + 1);
        case '(': {
            ++s;
            while (*s && *s != ')') { s = type_end(s, depth + 1); if (!s) return nullptr; }
            return *s == ')' ? s + 1 : nullptr;
        }
        case '{': {
            const char* k = type_end(s + 1, depth + 1);
            const char* v = k ? type_end(k, depth + 1) : nullptr;
            return v && *v == '}' ? v + 1 : nullptr;
        }
        default: return s + 1;
    }
}

// Passes over one value of the complete type at `s'.
void skip(reader& r, const char* s, int depth = 0) {
    if (depth > 64) { r.ok = false; return; }
    okl_uptr len = 0;
    switch (*s) {
        case 'y': r.byte(); return;
        case 'n': case 'q': r.align(2); if (r.need(2)) r.i += 2; return;
        case 'b': case 'i': case 'u': case 'h': r.u32(); return;
        case 'x': case 't': case 'd': r.align(8); if (r.need(8)) r.i += 8; return;
        case 's': case 'o': r.str(len); return;
        case 'g': r.sig(len); return;
        case 'v': {
            // The signature is the message's own, terminated (reader::sig).
            const char* inner = r.sig(len);
            if (!r.ok || len == 0 || type_end(inner) != inner + len) { r.ok = false; return; }
            skip(r, inner, depth + 1);
            return;
        }
        case 'a': {
            const okl_u32 bytes = r.u32();
            r.align(alignment_of(s[1]));
            if (r.need(bytes)) r.i += bytes;
            return;
        }
        case '(': {
            r.align(8);
            const char* e = s + 1;
            while (r.ok && *e && *e != ')') { skip(r, e, depth + 1); e = type_end(e, depth + 1); if (!e) { r.ok = false; return; } }
            return;
        }
        case '{': {
            r.align(8);
            skip(r, s + 1, depth + 1);
            const char* v = type_end(s + 1, depth + 1);
            if (!v) { r.ok = false; return; }
            skip(r, v, depth + 1);
            return;
        }
        default: r.ok = false; return;
    }
}

// --- the connection ----------------------------------------------------------------

okl_u64 now() { return static_cast<okl_u64>(kal_time_monotonic()); }

// Bytes in, waiting no later than `deadline': kal_err_again when it passes.
int receive(int fd, wire& w, okl_u64 deadline) {
    if (w.taken > 0 && w.taken == w.held) { w.taken = 0; w.held = 0; }
    if (w.held == kIn) return kal_err_no_memory;   // a message larger than any this asks for
    for (;;) {
        const okl_u64 t = now();
        if (t >= deadline) return kal_err_again;
        const okl_u64 left = deadline - t;
        struct { int fd; short events, revents; } pfd{ fd, okl::poll_in, 0 };
        okl::ktimespec ts{ static_cast<okl_i64>(left / 1000000000u), static_cast<okl_i64>(left % 1000000000u) };
        const okl_long r = okl::sys(okl::nr_ppoll, reinterpret_cast<okl_long>(&pfd), 1, reinterpret_cast<okl_long>(&ts), 0, 0);
        if (okl::interrupted(r) || r == 0) continue;
        if (okl::failed(r)) return okl::translate(r);
        const okl_long got = okl::sys(okl::nr_read, fd, reinterpret_cast<okl_long>(w.in + w.held), static_cast<okl_long>(kIn - w.held));
        if (okl::interrupted(got)) continue;
        if (okl::failed(got)) return okl::translate(got);
        if (got == 0) return kal_err_closed;
        w.held += static_cast<okl_uptr>(got);
        if (w.held > w.high) w.high = w.held;
        return kal_ok;
    }
}

// Sent whole, without the signal a closed socket raises.
int transmit(int fd, const unsigned char* p, okl_uptr n) {
    okl_uptr done = 0;
    while (done < n) {
        const okl_long r = okl::sys(okl::nr_sendto, fd, reinterpret_cast<okl_long>(p + done),
                                    static_cast<okl_long>(n - done), 0x4000 /* MSG_NOSIGNAL */, 0, 0);
        if (okl::interrupted(r)) continue;
        if (okl::failed(r)) return r == -32 /* EPIPE */ ? kal_err_closed : okl::translate(r);
        done += static_cast<okl_uptr>(r);
    }
    return kal_ok;
}

// The bus's address: DBUS_SESSION_BUS_ADDRESS, whose first `unix:' entry with a
// path or an abstract name is used, else the user bus at
// $XDG_RUNTIME_DIR/bus, which is where a session started by the system's
// manager puts it. A value is unescaped (%XX). Null when neither names a socket.
struct address { unsigned char sun[110]; okl_long len; };

bool unescape_into(const char* v, okl_uptr n, char* out, okl_uptr cap, okl_uptr& len) {
    len = 0;
    for (okl_uptr i = 0; i < n; ++i) {
        unsigned c = static_cast<unsigned char>(v[i]);
        if (c == '%') {
            if (i + 2 >= n) return false;
            auto hex = [](char h) -> int { return h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1; };
            const int a = hex(v[i + 1]), b = hex(v[i + 2]);
            if (a < 0 || b < 0) return false;
            c = static_cast<unsigned>(a * 16 + b);
            i += 2;
        }
        if (len + 1 >= cap) return false;
        out[len++] = static_cast<char>(c);
    }
    out[len] = '\0';
    return true;
}

bool resolve(address& a) {
    char value[1024];
    const kal_intptr n = kal_env_var("DBUS_SESSION_BUS_ADDRESS", 24, value, sizeof value);
    if (n > 0 && static_cast<okl_uptr>(n) < sizeof value) {
        okl_uptr i = 0;
        const okl_uptr len = static_cast<okl_uptr>(n);
        while (i < len) {
            okl_uptr end = i;
            while (end < len && value[end] != ';') ++end;
            // one entry: transport ':' key=value(,key=value)*
            const char unix_[] = "unix:";
            bool is_unix = end - i > 5;
            for (okl_uptr k = 0; is_unix && k < 5; ++k) if (value[i + k] != unix_[k]) is_unix = false;
            if (is_unix) {
                okl_uptr k = i + 5;
                while (k < end) {
                    okl_uptr e = k;
                    while (e < end && value[e] != ',') ++e;
                    okl_uptr eq = k;
                    while (eq < e && value[eq] != '=') ++eq;
                    const bool is_path = eq - k == 4 && same(value + k, 4, "path");
                    const bool is_abstract = eq - k == 8 && same(value + k, 8, "abstract");
                    if ((is_path || is_abstract) && eq < e) {
                        char name[108];
                        okl_uptr nlen = 0;
                        if (unescape_into(value + eq + 1, e - eq - 1, name, sizeof name - (is_abstract ? 1 : 0), nlen) && nlen > 0) {
                            okl::fill(a.sun, 0, sizeof a.sun);
                            a.sun[0] = 1; a.sun[1] = 0;   // AF_UNIX
                            if (is_path) {
                                okl::copy(a.sun + 2, name, nlen + 1);
                                a.len = static_cast<okl_long>(2 + nlen + 1);
                            } else {
                                a.sun[2] = 0;             // the abstract namespace
                                okl::copy(a.sun + 3, name, nlen);
                                a.len = static_cast<okl_long>(3 + nlen);
                            }
                            return true;
                        }
                    }
                    k = e + 1;
                }
            }
            i = end + 1;
        }
        return false;
    }
    char dir[1024];
    const kal_intptr d = kal_env_var("XDG_RUNTIME_DIR", 15, dir, sizeof dir);
    if (d <= 0 || static_cast<okl_uptr>(d) + 5 > 107) return false;
    okl::fill(a.sun, 0, sizeof a.sun);
    a.sun[0] = 1; a.sun[1] = 0;
    okl::copy(a.sun + 2, dir, static_cast<okl_uptr>(d));
    okl::copy(a.sun + 2 + d, "/bus", 5);
    a.len = static_cast<okl_long>(2 + d + 5);
    return true;
}

// The authentication the bus asks of a local client: the user's number, in
// hexadecimal digits of its decimal spelling (EXTERNAL; the kernel vouches for
// it through the socket).
int authenticate(int fd, wire& w, okl_u64 deadline) {
    okl_u32 uid = static_cast<okl_u32>(okl::sys(okl::nr_getuid));
    char decimal[12]; int dn = 0;
    do { decimal[dn++] = static_cast<char>('0' + uid % 10); uid /= 10; } while (uid);
    unsigned char line[64];
    okl_uptr n = 0;
    const char head[] = "AUTH EXTERNAL ";
    line[n++] = 0;
    for (okl_uptr k = 0; k + 1 < sizeof head; ++k) line[n++] = static_cast<unsigned char>(head[k]);
    static const char hex[] = "0123456789abcdef";
    while (dn) { const unsigned c = static_cast<unsigned char>(decimal[--dn]); line[n++] = hex[c >> 4]; line[n++] = hex[c & 15]; }
    line[n++] = '\r'; line[n++] = '\n';
    if (const int rc = transmit(fd, line, n); rc != kal_ok) return rc;
    for (;;) {
        for (okl_uptr k = w.taken; k + 1 < w.held; ++k) {
            if (w.in[k] == '\r' && w.in[k + 1] == '\n') {
                const bool accepted = k - w.taken >= 2 && w.in[w.taken] == 'O' && w.in[w.taken + 1] == 'K';
                w.taken = k + 2;
                if (!accepted) return kal_err_permission;
                const unsigned char begin[] = { 'B', 'E', 'G', 'I', 'N', '\r', '\n' };
                return transmit(fd, begin, sizeof begin);
            }
        }
        if (const int rc = receive(fd, w, deadline); rc != kal_ok) return rc;
    }
}

// --- one call ----------------------------------------------------------------------

struct call {
    const char* destination;
    const char* path; okl_uptr path_len;
    const char* interface;
    const char* member;
    const char* signature;   // of the body; "" for none
};

struct reply {
    bool    error = false;
    char    error_name[96] = {};
    const char* signature = "";
    okl_uptr signature_len = 0;
    reader  body{ nullptr, 0 };
};

// The header of a method call; the body follows from the returned offset.
okl_uptr begin_call(writer& m, okl_u32 serial, const call& c, unsigned flags) {
    m.byte('l'); m.byte(1); m.byte(flags); m.byte(1);
    m.u32(0);            // the body's length, written when it is known
    m.u32(serial);
    auto fields = m.open_array(8);
    auto field = [&](unsigned code, const char* type, const char* v, okl_uptr len) {
        m.pad(8); m.byte(code); m.sig(type);
        if (type[0] == 'g') m.sig(v); else m.str(v, len);
    };
    field(1, "o", c.path, c.path_len);
    field(2, "s", c.interface, okl::length(c.interface));
    field(3, "s", c.member, okl::length(c.member));
    field(6, "s", c.destination, okl::length(c.destination));
    if (c.signature[0]) field(8, "g", c.signature, 0);
    m.close_array(fields);
    m.pad(8);
    return m.n;
}

void end_call(writer& m, okl_uptr body) { m.at(4, static_cast<okl_u32>(m.n - body)); }

// Sends the call, then reads messages until its reply: a signal, or a call to
// this client, is passed over. kal_err_again when no reply comes within the
// bound.
int exchange(int fd, wire& w, writer& m, okl_u32 serial, reply& out) {
    if (!m.ok) return kal_err_no_space;
    if (const int rc = transmit(fd, m.p, m.n); rc != kal_ok) return rc;
    const okl_u64 deadline = now() + kBoundNs;
    for (;;) {
        // Whole messages held, in order.
        while (w.held - w.taken >= 16) {
            const unsigned char* h = w.in + w.taken;
            if (h[0] != 'l' || h[3] != 1) return kal_err_io;   // this machine's order, version 1
            reader fixed{ h, 16 };
            fixed.i = 4;
            const okl_u32 body_len = fixed.u32();
            fixed.u32();
            const okl_u32 fields_len = fixed.u32();
            const okl_uptr header = (16u + fields_len + 7u) & ~static_cast<okl_uptr>(7u);
            const okl_uptr total = header + body_len;
            if (fields_len > kIn || body_len > kIn || total > kIn) return kal_err_no_memory;
            if (w.held - w.taken < total) break;
            const unsigned type = h[1];
            reader r{ h, total };
            r.i = 16;
            okl_u32 reply_serial = 0;
            const char* sig = "";
            okl_uptr sig_len = 0;
            const char* ename = nullptr;
            okl_uptr ename_len = 0;
            const okl_uptr fields_end = 16 + fields_len;
            while (r.ok && r.i < fields_end) {
                r.align(8);
                if (r.i >= fields_end) break;
                const unsigned code = r.byte();
                okl_uptr tl = 0;
                const char* t = r.sig(tl);
                if (!r.ok || tl != 1) return kal_err_io;
                if (code == 5 && t[0] == 'u') reply_serial = r.u32();
                else if (code == 8 && t[0] == 'g') sig = r.sig(sig_len);
                else if (code == 4 && t[0] == 's') ename = r.str(ename_len);
                else { char one[2] = { t[0], 0 }; skip(r, one); }
            }
            if (!r.ok) return kal_err_io;
            w.taken += total;
            if ((type == 2 || type == 3) && reply_serial == serial) {
                out.error = type == 3;
                if (ename) {
                    const okl_uptr k = ename_len < sizeof out.error_name - 1 ? ename_len : sizeof out.error_name - 1;
                    okl::copy(out.error_name, ename, k);
                    out.error_name[k] = 0;
                }
                out.signature = sig;
                out.signature_len = sig_len;
                out.body = reader{ h, total };
                out.body.i = header;
                return kal_ok;
            }
        }
        if (w.taken > 0 && w.held > w.taken && w.held == kIn) {
            // Make room: what is unread moves to the front.
            const okl_uptr rest = w.held - w.taken;
            for (okl_uptr k = 0; k < rest; ++k) w.in[k] = w.in[w.taken + k];
            w.held = rest; w.taken = 0;
        }
        if (const int rc = receive(fd, w, deadline); rc != kal_ok) return rc;
    }
}

bool signature_is(const reply& r, const char* want) { return same(r.signature, r.signature_len, want); }

// The service's errors, in the closed set (clause 5.2).
int error_of(const reply& r) {
    const char* e = r.error_name;
    auto is = [&](const char* name) { return same(e, okl::length(e), name); };
    if (is("org.freedesktop.Secret.Error.IsLocked"))                 return kal_err_again;
    if (is("org.freedesktop.Secret.Error.NoSuchObject"))             return kal_err_not_found;
    if (is("org.freedesktop.DBus.Error.ServiceUnknown") ||
        is("org.freedesktop.DBus.Error.NameHasNoOwner") ||
        is("org.freedesktop.DBus.Error.Spawn.ChildExited") ||
        is("org.freedesktop.DBus.Error.Spawn.ExecFailed") ||
        is("org.freedesktop.DBus.Error.Spawn.ServiceNotFound"))       return kal_err_not_found;
    if (is("org.freedesktop.DBus.Error.AccessDenied") ||
        is("org.freedesktop.DBus.Error.AuthFailed"))                 return kal_err_permission;
    if (is("org.freedesktop.DBus.Error.NoReply") ||
        is("org.freedesktop.DBus.Error.Timeout") ||
        is("org.freedesktop.DBus.Error.TimedOut") ||
        is("org.freedesktop.DBus.Error.LimitsExceeded"))             return kal_err_again;
    if (is("org.freedesktop.DBus.Error.NoMemory"))                   return kal_err_no_memory;
    return kal_err_io;
}

constexpr const char kSecrets[]  = "org.freedesktop.secrets";
constexpr const char kService[]  = "/org/freedesktop/secrets";

struct conversation {
    int fd;
    okl_u32* serial;
    wire& w;
    okl_u32 next() { *serial += 1; if (*serial == 0) *serial = 1; return *serial; }

    // A call whose body is written by `body', and whose reply's signature must be
    // `expect'. An error reply is mapped; a reply of another shape is kal_err_io.
    template <class Body>
    int run(const call& c, Body&& body, const char* expect, reply& out) {
        writer m{ w.out, kOut };
        const okl_u32 serial = next();
        const okl_uptr at = begin_call(m, serial, c, 0);
        body(m);
        end_call(m, at);
        const int rc = exchange(fd, w, m, serial, out);
        wipe(w.out, m.n);   // the call may have carried a secret
        if (rc != kal_ok) return rc;
        if (out.error) return error_of(out);
        if (!signature_is(out, expect)) return kal_err_io;
        return kal_ok;
    }
};

auto none = [](writer&) {};

bool keep_path(reader& r, char* to, okl_u32& to_len) {
    okl_uptr len = 0;
    const char* p = r.str(len);
    if (!r.ok || len >= kPath) return false;
    okl::copy(to, p, len);
    to[len] = 0;
    to_len = static_cast<okl_u32>(len);
    return true;
}

bool is_root(const char* p, okl_uptr len) { return len == 1 && p[0] == '/'; }

// A prompt the service handed back is withdrawn, never shown.
void dismiss(conversation& talk, const char* prompt, okl_uptr len) {
    reply r;
    talk.run(call{ kSecrets, prompt, len, "org.freedesktop.Secret.Prompt", "Dismiss", "" }, none, "", r);
}

// The items of the collection with the pair's two attributes, as paths kept in
// `paths' (up to eight; a ninth is not reached).
struct found { char path[8][kPath]; okl_u32 len[8]; int count = 0; };

void attributes(writer& m, const char* service, okl_uptr sn, const char* account, okl_uptr an, bool schema) {
    auto a = m.open_array(8);
    m.pad(8); m.str("service"); m.str(service, sn);
    m.pad(8); m.str("username"); m.str(account, an);
    if (schema) { m.pad(8); m.str("xdg:schema"); m.str("org.freedesktop.Secret.Generic"); }
    m.close_array(a);
}

int search(conversation& talk, const slot& sl, const char* service, okl_uptr sn, const char* account, okl_uptr an, found& f) {
    reply r;
    const int rc = talk.run(call{ kSecrets, sl.collection, sl.collection_len, "org.freedesktop.Secret.Collection", "SearchItems", "a{ss}" },
                            [&](writer& m) { attributes(m, service, sn, account, an, false); }, "ao", r);
    if (rc != kal_ok) return rc;
    const okl_u32 bytes = r.body.u32();
    const okl_uptr end = r.body.i + bytes;
    while (r.body.ok && r.body.i < end && f.count < 8) {
        if (!keep_path(r.body, f.path[f.count], f.len[f.count])) return kal_err_io;
        ++f.count;
    }
    return r.body.ok ? kal_ok : kal_err_io;
}

void secret_struct(writer& m, const slot& sl, const void* secret, okl_uptr len) {
    m.pad(8);
    m.str(sl.session, sl.session_len);
    m.bytes("", 0);                                         // parameters: none for `plain'
    m.bytes(secret, len);
    m.str(is_text(static_cast<const unsigned char*>(secret), len) ? "text/plain" : "application/octet-stream");
}

// --- opening -------------------------------------------------------------------------

int connect_to(const address& a, int& fd_out) {
    const okl_long fd = okl::sys(okl::nr_socket, 1 /* AF_UNIX */, okl::sock_stream | okl::sock_cloexec, 0);
    if (okl::failed(fd)) return okl::translate(fd);
    for (;;) {
        const okl_long r = okl::sys(okl::nr_connect, fd, reinterpret_cast<okl_long>(a.sun), a.len);
        if (okl::interrupted(r)) continue;
        if (okl::failed(r)) {
            okl::sys(okl::nr_close, fd);
            // Nothing listening is a session without a bus: no store.
            return (r == -okl::e_noent || r == -111 /* ECONNREFUSED */ || r == -okl::e_acces) ? kal_err_not_found
                                                                                             : okl::translate(r);
        }
        break;
    }
    fd_out = static_cast<int>(fd);
    return kal_ok;
}

// The bus, the session and the default collection, unlocked.
int establish(slot& sl, wire& w) {
    address a{};
    if (!resolve(a)) return kal_err_not_found;
    int fd = -1;
    if (const int rc = connect_to(a, fd); rc != kal_ok) return rc;
    sl.fd = fd;
    sl.serial = 0;
    const okl_u64 deadline = now() + kBoundNs;
    int rc = authenticate(fd, w, deadline);
    if (rc == kal_err_closed) rc = kal_err_not_found;
    if (rc != kal_ok) return rc;
    conversation talk{ fd, &sl.serial, w };
    reply r;
    rc = talk.run(call{ "org.freedesktop.DBus", "/org/freedesktop/DBus", 21, "org.freedesktop.DBus", "Hello", "" }, none, "s", r);
    if (rc != kal_ok) return rc == kal_err_closed ? kal_err_not_found : rc;

    rc = talk.run(call{ kSecrets, kService, sizeof kService - 1, "org.freedesktop.Secret.Service", "OpenSession", "sv" },
                  [](writer& m) { m.str("plain"); m.sig("s"); m.str(""); }, "vo", r);
    if (rc != kal_ok) return rc;
    skip(r.body, "v");
    if (!keep_path(r.body, sl.session, sl.session_len)) return kal_err_io;

    rc = talk.run(call{ kSecrets, kService, sizeof kService - 1, "org.freedesktop.Secret.Service", "ReadAlias", "s" },
                  [](writer& m) { m.str("default"); }, "o", r);
    if (rc != kal_ok) return rc;
    if (!keep_path(r.body, sl.collection, sl.collection_len)) return kal_err_io;
    if (is_root(sl.collection, sl.collection_len)) return kal_err_again;   // nowhere yet to keep a secret

    rc = talk.run(call{ kSecrets, sl.collection, sl.collection_len, "org.freedesktop.DBus.Properties", "Get", "ss" },
                  [](writer& m) { m.str("org.freedesktop.Secret.Collection"); m.str("Locked"); }, "v", r);
    if (rc != kal_ok) return rc;
    okl_uptr tl = 0;
    const char* t = r.body.sig(tl);
    if (!r.body.ok || tl != 1 || t[0] != 'b') return kal_err_io;
    if (r.body.u32() != 0) return kal_err_again;                           // locked
    return r.body.ok ? kal_ok : kal_err_io;
}

void hang_up(slot& sl) {
    if (sl.fd >= 0) okl::sys(okl::nr_close, sl.fd);
    sl.fd = -1;
    wipe(sl.session, sizeof sl.session);
    wipe(sl.collection, sizeof sl.collection);
    sl.session_len = sl.collection_len = 0;
}

}  // namespace

extern "C" {

int kal_secret_open(kal_secret_store* out) {
    if (out == nullptr) return kal_err_invalid;
    for (int k = 0; k < kSlots; ++k) {
        slot& sl = g_slots[k];
        // The slot is taken under its lock and set up outside it: an exchange
        // may take the whole bound, and another context opening a store meanwhile
        // takes another slot rather than waiting for this one.
        acquire(&sl.lock);
        if (sl.open) { release(&sl.lock); continue; }
        sl.open = 2;
        sl.fd = -1;
        release(&sl.lock);
        wire w;
        int rc = w.map() ? kal_ok : kal_err_no_memory;
        if (rc == kal_ok) rc = establish(sl, w);
        acquire(&sl.lock);
        if (rc != kal_ok) {
            hang_up(sl);
            sl.open = 0;
            release(&sl.lock);
            return rc;
        }
        sl.open = 1;
        out->h = handle_of(k, sl.generation);
        release(&sl.lock);
        return kal_ok;
    }
    return kal_err_no_memory;
}

void kal_secret_close(kal_secret_store s) {
    slot* sl = held(s);
    if (sl == nullptr) return;
    // The session ends with the connection; the service closes it then.
    hang_up(*sl);
    sl->open = 0;
    sl->generation += 1;
    release(&sl->lock);
}

int kal_secret_put(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an,
                   const void* secret, kal_uintptr len) {
    if (!admissible(service, sn) || !admissible(account, an) || (secret == nullptr && len != 0)) return kal_err_invalid;
    if (len > kOut - 2048) return kal_err_no_space;   // the call must hold it beside its names
    slot* sl = held(s);
    if (sl == nullptr) return kal_err_invalid;
    wire w;
    int rc = w.map() ? kal_ok : kal_err_no_memory;
    if (rc == kal_ok) {
        conversation talk{ sl->fd, &sl->serial, w };
        found f;
        rc = search(talk, *sl, service, sn, account, an, f);
        if (rc == kal_ok && f.count > 0) {
            // The name has a secret: it is given the new bytes in place, so the
            // item keeps whatever else the tool that made it wrote on it. A
            // second item under the same pair (two tools made one each) is
            // removed, so the name has one secret again.
            reply r;
            rc = talk.run(call{ kSecrets, f.path[0], f.len[0], "org.freedesktop.Secret.Item", "SetSecret", "(oayays)" },
                          [&](writer& m) { secret_struct(m, *sl, secret, len); }, "", r);
            for (int k = 1; rc == kal_ok && k < f.count; ++k) {
                rc = talk.run(call{ kSecrets, f.path[k], f.len[k], "org.freedesktop.Secret.Item", "Delete", "" }, none, "o", r);
                okl_uptr pl = 0;
                const char* prompt = rc == kal_ok ? r.body.str(pl) : nullptr;
                if (prompt && !is_root(prompt, pl)) { dismiss(talk, prompt, pl); rc = kal_err_again; }
            }
        } else if (rc == kal_ok) {
            char label[KAL_SECRET_NAME_MAX * 2 + 3];
            okl_uptr ln = 0;
            for (kal_uintptr k = 0; k < sn; ++k) label[ln++] = service[k];
            label[ln++] = ':'; label[ln++] = ' ';
            for (kal_uintptr k = 0; k < an; ++k) label[ln++] = account[k];
            reply r;
            rc = talk.run(call{ kSecrets, sl->collection, sl->collection_len, "org.freedesktop.Secret.Collection", "CreateItem", "a{sv}(oayays)b" },
                          [&](writer& m) {
                              auto props = m.open_array(8);
                              m.pad(8); m.str("org.freedesktop.Secret.Item.Label"); m.sig("s"); m.str(label, ln);
                              m.pad(8); m.str("org.freedesktop.Secret.Item.Attributes"); m.sig("a{ss}");
                              attributes(m, service, sn, account, an, true);
                              m.close_array(props);
                              secret_struct(m, *sl, secret, len);
                              m.u32(1);   // replace an item with these attributes
                          }, "oo", r);
            if (rc == kal_ok) {
                okl_uptr il = 0, pl = 0;
                r.body.str(il);
                const char* prompt = r.body.str(pl);
                if (!r.body.ok) rc = kal_err_io;
                else if (!is_root(prompt, pl)) { dismiss(talk, prompt, pl); rc = kal_err_again; }
            }
        }
    }
    release(&sl->lock);
    return rc;
}

kal_intptr kal_secret_get(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an,
                          void* out, kal_uintptr cap) {
    if (!admissible(service, sn) || !admissible(account, an) || (out == nullptr && cap != 0)) return -kal_err_invalid;
    slot* sl = held(s);
    if (sl == nullptr) return -kal_err_invalid;
    wire w;
    kal_intptr result = w.map() ? 0 : -kal_err_no_memory;
    if (result == 0) {
        conversation talk{ sl->fd, &sl->serial, w };
        found f;
        int rc = search(talk, *sl, service, sn, account, an, f);
        if (rc == kal_ok && f.count == 0) rc = kal_err_not_found;
        reply r;
        if (rc == kal_ok)
            rc = talk.run(call{ kSecrets, f.path[0], f.len[0], "org.freedesktop.Secret.Item", "GetSecret", "o" },
                          [&](writer& m) { m.str(sl->session, sl->session_len); }, "(oayays)", r);
        if (rc == kal_ok) {
            reader& b = r.body;
            b.align(8);
            okl_uptr len = 0;
            b.str(len);                  // the session
            b.bytes(len);                // the parameters
            const unsigned char* value = b.bytes(len);
            if (!b.ok) rc = kal_err_io;
            else {
                const okl_uptr k = len < cap ? len : cap;
                okl::copy(out, value, k);
                result = static_cast<kal_intptr>(len);
            }
        }
        if (rc != kal_ok) result = -rc;
    }
    release(&sl->lock);
    return result;
}

int kal_secret_remove(kal_secret_store s, const char* service, kal_uintptr sn, const char* account, kal_uintptr an) {
    if (!admissible(service, sn) || !admissible(account, an)) return kal_err_invalid;
    slot* sl = held(s);
    if (sl == nullptr) return kal_err_invalid;
    wire w;
    int rc = w.map() ? kal_ok : kal_err_no_memory;
    if (rc == kal_ok) {
        conversation talk{ sl->fd, &sl->serial, w };
        found f;
        rc = search(talk, *sl, service, sn, account, an, f);
        if (rc == kal_ok && f.count == 0) rc = kal_err_not_found;
        for (int k = 0; rc == kal_ok && k < f.count; ++k) {
            reply r;
            rc = talk.run(call{ kSecrets, f.path[k], f.len[k], "org.freedesktop.Secret.Item", "Delete", "" }, none, "o", r);
            okl_uptr pl = 0;
            const char* prompt = rc == kal_ok ? r.body.str(pl) : nullptr;
            if (rc == kal_ok && !r.body.ok) rc = kal_err_io;
            else if (prompt && !is_root(prompt, pl)) { dismiss(talk, prompt, pl); rc = kal_err_again; }
        }
    }
    release(&sl->lock);
    return rc;
}

}  // extern "C"
