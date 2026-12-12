// What one unit of this implementation defines for another: the operations each interface's unit
// implements for one kind of resource, which the general operations of openkal 0.27 --- kal_close,
// kal_stream_of, kal_props, and openkal.conn --- dispatch to. None begins with `kal_`, so none is part
// of the surface (clause 9).
#pragma once
#include "sys.h"
#include <openkal.h>

extern "C" {

// fs.cpp
void okl_fs_close_dir(kal_dir d);
void okl_fs_close_file(kal_file f);
kal_stream okl_fs_stream(kal_file f);
// process.cpp
void okl_process_close(kal_process p);
void okl_job_close(kal_job j);
void okl_pipe_close(kal_stream s);
// secret.cpp, datagram.cpp
void okl_secret_close(kal_secret_store s);
void okl_datagram_close(kal_datagram d);

// net.cpp: the stream shape
int okl_net_connect(const kal_endpoint* to, kal_conn* out);
int okl_net_listen(const kal_endpoint* local, kal_listener* out);
int okl_net_accept(kal_listener l, kal_conn* out);
int okl_net_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out);
int okl_net_connect_at(kal_dir base, const char* name, kal_uintptr len, kal_conn* out);
kal_stream okl_net_stream(kal_conn c);
int okl_net_peer(kal_conn c, kal_endpoint* out);
int okl_net_local(kal_conn c, kal_endpoint* out);
int okl_net_listener_local(kal_listener l, kal_endpoint* out);
int okl_net_shutdown(kal_conn c, int direction);
void okl_net_close(kal_conn c);
void okl_net_close_listener(kal_listener l);

// channel.cpp: the message shapes, and the stream with handles
int okl_channel_pair(kal_conn* a, kal_conn* b);
int okl_channel_send(kal_conn c, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count);
int okl_channel_receive(kal_conn c, void* bytes, kal_uintptr room, kal_uintptr* len,
                        kal_handle* handles, kal_uintptr slots, kal_uintptr* count);
void okl_channel_close(kal_conn c);
int okl_channel_limits(kal_uintptr* bytes, kal_uintptr* handles);
kal_stream okl_channel_stream(kal_conn c);
int okl_channel_adopt(kal_stream s, kal_conn* out);
int okl_channel_listen_at(kal_dir base, const char* name, kal_uintptr len, kal_listener* out);
int okl_channel_accept(kal_listener l, kal_conn* out);
int okl_channel_connect_at(kal_dir base, const char* name, kal_uintptr len, kal_conn* out);
void okl_channel_listener_close(kal_listener l);
int okl_stream_send(int fd, const void* bytes, kal_uintptr len, const kal_handle* handles, kal_uintptr count,
                    kal_uintptr* sent);
int okl_stream_receive(int fd, void* bytes, kal_uintptr room, kal_uintptr* got,
                       kal_handle* handles, kal_uintptr slots, kal_uintptr* count);
bool okl_is_message_conn(int fd);
kal_uintptr okl_conn_max_handles(void);

// Each interface's properties (kal_props).
kal_uintptr okl_random_props(void);
kal_uintptr okl_time_props(void);
kal_uintptr okl_process_props(void);
kal_uintptr okl_task_props(void);
kal_uintptr okl_exec_props(void);
kal_uintptr okl_space_props(void);
kal_uintptr okl_region_props(void);
kal_uintptr okl_prof_props(void);
kal_uintptr okl_debug_props(void);
kal_uintptr okl_datagram_props(void);
kal_uintptr okl_net_props(void);

}
