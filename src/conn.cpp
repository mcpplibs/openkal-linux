// openkal.conn (openkal 0.27, clause 7.22), as this kernel does it.
//
// THE SHAPE IS THE SOCKET'S, SO IT IS NOT STORED. A message shape is a local socket that keeps
// boundaries (`SOCK_SEQPACKET', channel.cpp); a stream shape is a stream socket, local or TCP
// (net.cpp). Every operation asks the socket which it is, so a connection carries nothing beside its
// descriptor and nothing is kept in a table (clause 7.1). A stream reached at a name carries handles
// beside its bytes (`SCM_RIGHTS', no header) whenever a send gives some: that is the shape
// KAL_CONN_HANDLES, and it is the same socket as the plain stream.
#include "sys.h"
#include "handle.h"
#include "internal.h"

namespace {

constexpr kal_uintptr kMessage = KAL_CONN_MESSAGE;

bool message_shape(kal_uintptr shape) { return (shape & kMessage) != 0; }
bool known_shape(kal_uintptr shape) { return (shape & ~(KAL_CONN_MESSAGE | KAL_CONN_HANDLES)) == 0; }

// Exactly one of a name and an endpoint.
int place_kind(const kal_place* at) {
    if (at == nullptr || at->size < sizeof(kal_place)) return -1;
    const bool name = at->name != nullptr || at->len != 0;
    const bool address = at->endpoint != nullptr;
    if (name == address) return -1;
    return name ? 0 : 1;
}

}  // namespace

extern "C" {

int kal_conn_pair(kal_uintptr shape, kal_conn* a, kal_conn* b) {
    if (!known_shape(shape) || a == nullptr || b == nullptr) return kal_err_invalid;
    if (message_shape(shape)) return okl_channel_pair(a, b);
    int fds[2] = { -1, -1 };
    const okl_long r = okl::sys(okl::nr_socketpair, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */ | 0x80000 /* CLOEXEC */, 0,
                                reinterpret_cast<okl_long>(fds));
    if (okl::failed(r)) return okl::translate(r);
    *a = kal_conn{ okl::pack(fds[0]) };
    *b = kal_conn{ okl::pack(fds[1]) };
    return kal_ok;
}

int kal_conn_listen(kal_uintptr shape, const kal_place* at, kal_listener* out) {
    if (!known_shape(shape) || out == nullptr) return kal_err_invalid;
    switch (place_kind(at)) {
        case 0: return message_shape(shape) ? okl_channel_listen_at(at->dir, at->name, at->len, out)
                                            : okl_net_listen_at(at->dir, at->name, at->len, out);
        case 1: return shape == 0 ? okl_net_listen(at->endpoint, out) : kal_err_not_supported;
        default: return kal_err_invalid;
    }
}

int kal_conn_accept(kal_listener l, kal_conn* out) {
    if (out == nullptr) return kal_err_invalid;
    const int fd = okl::unpack(l.h);
    if (fd < 0) return kal_err_invalid;
    return okl_is_message_conn(fd) ? okl_channel_accept(l, out) : okl_net_accept(l, out);
}

int kal_conn_open(kal_uintptr shape, const kal_place* at, kal_conn* out) {
    if (!known_shape(shape) || out == nullptr) return kal_err_invalid;
    switch (place_kind(at)) {
        case 0: return message_shape(shape) ? okl_channel_connect_at(at->dir, at->name, at->len, out)
                                            : okl_net_connect_at(at->dir, at->name, at->len, out);
        case 1: return shape == 0 ? okl_net_connect(at->endpoint, out) : kal_err_not_supported;
        default: return kal_err_invalid;
    }
}

int kal_conn_adopt(kal_stream s, kal_uintptr shape, kal_conn* out) {
    if (!known_shape(shape) || out == nullptr) return kal_err_invalid;
    if (message_shape(shape)) return okl_channel_adopt(s, out);
    const okl_long fd = static_cast<okl_long>(s.h);
    if (fd < 0 || fd >= okl::kMaxDescriptor || okl_is_message_conn(static_cast<int>(fd))) return kal_err_invalid;
    int type = 0;
    unsigned len = sizeof type;
    if (okl::failed(okl::sys(okl::nr_getsockopt, fd, 1 /* SOL_SOCKET */, 3 /* SO_TYPE */,
                             reinterpret_cast<okl_long>(&type), reinterpret_cast<okl_long>(&len))) || type != 1)
        return kal_err_invalid;
    *out = kal_conn{ okl::pack(static_cast<int>(fd)) };
    return kal_ok;
}

int kal_conn_send(kal_conn l, const kal_message* m, kal_uintptr* sent) {
    if (m == nullptr || sent == nullptr || m->size < sizeof(kal_message)) return kal_err_invalid;
    const int fd = okl::unpack(l.h);
    if (fd < 0) return kal_err_invalid;
    if (okl_is_message_conn(fd)) {
        const int e = okl_channel_send(l, m->bytes, m->len, m->handles, m->count);
        *sent = e == kal_ok ? m->len : 0;
        return e;
    }
    return okl_stream_send(fd, m->bytes, m->len, m->handles, m->count, sent);
}

int kal_conn_recv(kal_conn l, kal_message* m) {
    if (m == nullptr || m->size < sizeof(kal_message)) return kal_err_invalid;
    const int fd = okl::unpack(l.h);
    if (fd < 0) return kal_err_invalid;
    kal_uintptr got = 0, count = 0;
    const int e = okl_is_message_conn(fd)
        ? okl_channel_receive(l, m->bytes, m->len, &got, m->handles, m->count, &count)
        : okl_stream_receive(fd, m->bytes, m->len, &got, m->handles, m->count, &count);
    if (e == kal_ok || e == kal_err_no_space) {
        m->len = got;
        m->count = count;
    }
    return e;
}

int kal_conn_shutdown(kal_conn l, int direction) { return okl_net_shutdown(l, direction); }

int kal_conn_endpoint(kal_handle h, int which, kal_endpoint* out) {
    if (out == nullptr) return kal_err_invalid;
    if (h.kind == KAL_KIND_CONN) {
        if (which == KAL_CONN_PEER) return okl_net_peer(kal_conn{ h.h }, out);
        if (which == KAL_CONN_LOCAL) return okl_net_local(kal_conn{ h.h }, out);
        return kal_err_invalid;
    }
    if (h.kind == KAL_KIND_LISTENER && which == KAL_CONN_LOCAL) return okl_net_listener_local(kal_listener{ h.h }, out);
    return kal_err_invalid;
}

int kal_conn_limits(kal_uintptr shape, kal_uintptr* bytes, kal_uintptr* handles) {
    if (!known_shape(shape) || bytes == nullptr || handles == nullptr) return kal_err_invalid;
    if (message_shape(shape)) {
        const int e = okl_channel_limits(bytes, handles);
        if (e == kal_ok && (shape & KAL_CONN_HANDLES) == 0) *handles = 0;
        return e;
    }
    *bytes = ~kal_uintptr{0};   // a stream send is bounded by nothing but the caller's buffer
    *handles = (shape & KAL_CONN_HANDLES) != 0 ? okl_conn_max_handles() : 0;
    return kal_ok;
}

}  // extern "C"
