// The operations every handle has (openkal 0.27): its release and its stream, dispatched on its kind
// to the unit of the interface the kind belongs to.
#include "sys.h"
#include "internal.h"

extern "C" {

void kal_close(kal_handle h) {
    switch (h.kind) {
        case KAL_KIND_DIR:          okl_fs_close_dir(kal_dir{ h.h }); return;
        case KAL_KIND_FILE:         okl_fs_close_file(kal_file{ h.h }); return;
        case KAL_KIND_CONN:         okl_net_close(kal_conn{ h.h }); return;
        case KAL_KIND_LISTENER:     okl_net_close_listener(kal_listener{ h.h }); return;
        case KAL_KIND_PROCESS:      okl_process_close(kal_process{ h.h }); return;
        case KAL_KIND_JOB:          okl_job_close(kal_job{ h.h }); return;
        case KAL_KIND_SECRET:       okl_secret_close(kal_secret_store{ h.h }); return;
        case KAL_KIND_DATAGRAM:     okl_datagram_close(kal_datagram{ h.h }); return;
        case KAL_KIND_STREAM_OWNED: okl_pipe_close(kal_stream{ h.h }); return;
        default: return;   // a borrowed stream, or a kind this version does not assign
    }
}

kal_stream kal_stream_of(kal_handle h) {
    switch (h.kind) {
        case KAL_KIND_FILE:         return okl_fs_stream(kal_file{ h.h });
        case KAL_KIND_CONN:         return okl_net_stream(kal_conn{ h.h });
        case KAL_KIND_STREAM:
        case KAL_KIND_STREAM_OWNED: return kal_stream{ h.h };
        default:                    return kal_stream{ ~kal_uintptr{0} };   // every operation on it is invalid
    }
}

}  // extern "C"
