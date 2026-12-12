# openkal-linux

The reference implementation of [openkal](https://github.com/mcpplibs/openkal)
for Linux, written on the kernel's own system-call interface.

```toml
[dependencies]
openkal = "0.27.0"

[target.'cfg(os = "linux")'.dependencies]
openkal-linux = "0.28.0"
```

## What 0.28.0 changes (openkal 0.27)

openkal 0.27 converges the surface (its `docs/model.md` is the model, `docs/migration/0.27.md` the
names), and this implementation follows it; nothing behaves differently.

- **One release and one stream view** (`src/handle.cpp`): `kal_close` and `kal_stream_of` dispatch on
  the handle's kind to the unit of its interface. An owned stream (`KAL_KIND_STREAM_OWNED`) is a pipe's
  end or a stream received; a borrowed one is never closed.
- **One enquiry of properties** (`src/version.cpp`): `kal_props(KAL_IFACE_*)` answers what each
  interface's own enquiry did.
- **`openkal.conn`** (`src/conn.cpp`): one transport whose shape is the socket's own, so nothing is
  kept beside the descriptor. A stream is a TCP socket or an `AF_UNIX` stream socket; the message shapes
  are the `SOCK_SEQPACKET` pair of 0.27.5's channel; the stream with handles
  (`KAL_CONN_HANDLES`) is the `AF_UNIX` stream socket with `SCM_RIGHTS` beside the bytes, a received
  descriptor arriving as a file --- the convention a display server's protocol uses. A connection reached at a
  name binds at `/proc/self/fd/<dir>/<name>` as before.
- **A file with no name** (`KAL_OPEN_ANONYMOUS`): `memfd_create`, read, written and mapped like any file.
- **The pipe** is `kal_process_pipe`, and `KAL_PROCESS_PROP_PIPE`.

The sections below use the names of the openkal each version was written against.

## What 0.27.6 adds (openkal 0.26.4)

`KAL_TERM_PASS_OUTPUT`: what a program writes reaches the display as written. The kernel's
processing of output (`OPOST`) is off while the position is set, and every flag it governs
(`ONLCR` among them) is kept for when it is on again; the mode word reports it from the same
flag. A session that relays the terminal its command runs on needs it: a program drawing the
whole screen moves the cursor down with a lone line feed, which `ONLCR` turned into a move to the
next line's start. The terminal suite observes the byte through a pseudo terminal.

## What 0.27.5 adds (openkal 0.26.3)

**A unit in the terminal's foreground.** `KAL_SPAWN_FOREGROUND` makes the started
program, in the process group that is its unit, set the terminal's foreground group
to its own before it replaces itself --- where the caller's group holds the
foreground, and with every signal held, so the step is not stopped by `SIGTTOU`.
`kal_process_job_foreground` gives the foreground to a unit (`TIOCSPGRP`, with
`SIGTTOU` held) where the caller's group holds it, and takes it back where the
group holding it has no member left (`kill(-group, 0)` is `ESRCH`); nothing is
kept between the two (clause 7.20). Observed on a pseudo-terminal that leads a
session the test makes (`tests/openkal_0_27.cpp`).

**A program without a controlling terminal.** `KAL_SPAWN_NO_TERMINAL` makes the
started program call `setsid` instead of `setpgid`: it leads a session of its own,
whose group is the new unit when one is asked for, and `/dev/tty` cannot be opened
in it. A terminal among its streams (`TCGETS` answers on it), a foreground beside it
and a unit that exists are refused before anything is started (clause 7.21).

**A channel that carries handles** (`openkal.channel`, clause 7.22). A pair of
local sockets that keeps message boundaries (`SOCK_SEQPACKET`), and the kernel's
transfer of descriptors (`SCM_RIGHTS`, installed close-on-exec): a message is one
packet, received whole or not at all. Each packet begins with its handle count and
each handle's kind, so a stream comes back as a stream and a directory as a
directory; a message that does not fit is measured with a peek (`MSG_TRUNC`) that
asks for no descriptors, and stays. An endpoint placed where a stream goes is taken
back by the started program as the channel it is (`kal_channel_adopt` checks the
socket's type). `KAL_PROCESS_PROP_UNIT_HELD` is not claimed: a unit is a process
group, which a member may leave with `setsid` or `setpgid`. Observed across a start
in `tests/openkal_0_27.cpp`. **Reached by a name** (`kal_channel_listen_at`,
`kal_channel_accept`, `kal_channel_connect_at`): a listening socket of the same kind,
bound where `kal_net_listen_at` binds its own (`/proc/self/fd/<dir>/<name>`), so a
connector's packets wait in its queue until it is accepted, and a connection never
accepted is reset when the listener closes. The suite holds 449 observations with
every feature.

**The tables of attenuated directories take no bytes of a program.** The table of
handles (4,096 entries of 32 bytes) and the table of roots (64 of 168 bytes) began
with members initialised to -1 (no descriptor, no root, no record), so the compiler
placed both, 141,824 bytes, in `.data`: every program that links the attenuation
carried them in its file and loaded them, whether it attenuated a directory or
not. A free entry and a free root are now all zero bytes, an entry known to be in
use by its `used` flag and a root by `live` as before, and each is given its values
where it is made (`new_entry`, `new_root`): both tables lie in `.bss`. Measured
with omui's smallest terminal application, which links them through mcpplibs.os:
141,824 bytes fewer loaded (from `.data` to `.bss`), its behaviour the same.

## What 0.27.4 adds (openkal 0.26.2)

**`openkal.secret`, through the Secret Service.** A secret a program keeps for its
user goes where the user's other secrets are: the collection the alias `default`
names (`login`, unlocked when the user logs in) of whatever answers to
`org.freedesktop.secrets` on the session bus --- gnome-keyring, KWallet's
service, KeePassXC. The client is this package's own (`src/secret.cpp`): a
socket to the bus named by `DBUS_SESSION_BUS_ADDRESS` (a path or an abstract
name), or the user bus at `$XDG_RUNTIME_DIR/bus`; the bus's EXTERNAL
authentication; and the eleven calls the API needs, marshalled by hand, because a
C library's D-Bus client is not reachable from beneath the C library and a
loader that is one static program has none to load. A secret is found by the
attributes `service` and `username`, which are the ones gh's and Python's
keyring libraries and libsecret's `secret-tool` use for the same pair.

| The session | `kal_secret_open` |
| --- | --- |
| no bus, or one reached only by another transport | `kal_err_not_found` |
| a bus with nothing answering to `org.freedesktop.secrets` | `kal_err_not_found` |
| a service with no default collection (making one asks for a password) | `kal_err_again` |
| the default collection locked | `kal_err_again` |
| a reply not within five seconds | `kal_err_again` |

Nothing waits for a person: a prompt the service hands back --- to unlock, to
confirm a creation or a deletion --- is dismissed, never shown, and the operation
is `kal_err_again`. The session's encryption is `plain`: the bus is this user's
own socket, and a party able to read it can open the unlocked collection itself.
Sixteen stores may be open at once; each holds its connection and session, and
the bytes of a secret are overwritten when an operation returns.

`tests/secret_store.cpp` makes each of those sessions with a private bus that
activates nothing and a scratch gnome-keyring, and compares the attributes with
libsecret's `secret-tool` in both directions. `tools/scratch-secret-service.sh`
gives the conformance suite a store of its own (below).

## What 0.27.3 changes

**A start that states no preference leaves the environment as it was given**
(openkal 0.26.1, clause 7.17). A start removed every `KAL_RESOURCES` variable the
caller gave and wrote this process's own preference where it was not balanced, so
a program of the environment that is not an openkal program --- a compiler, a
shell --- received a variable its caller had not written, and a caller that
composed an environment could not start a program with the default. The variable
is now written only for a start that states a preference; a caller that passes its
own environment on passes its preference with it. The suite of 0.26.1 observes
both starts.

## What 0.27.2 fixes

**The riscv64 record of a signal's action is 32 bytes.** The kernel's record is
24 bytes (handler, flags, mask). qemu's user-mode translator (8.2, and 7.2) lays it
out with a restorer before the mask: it writes 32 bytes for the action it returns
and reads the mask at the fourth word. The eight bytes after a 24-byte record were
overwritten, measured as a started image whose reset of the signals' actions
returned to its first signal on every query and never reached the replacement.
The record carries a fourth word, the size musl gives it; no action this
implementation installs states a mask, so the kernel and the translator read the
same one.

**An ended program's record is read only where it was written.** The usage of an
ended program not yet collected is the fifth argument of `waitid`, which Linux
writes whole when it reports the program. qemu's user-mode translator (8.2) takes
the call without the argument, and the zeros it left were read as a program with
no processor time and a peak of nothing. The peak is preset to a value the kernel
never writes, so a record that was not written is known as such. The program is
then not yet collected, and its entry answers what the entry keeps: the processor
time through the program's clock and the page faults from `/proc/<pid>/stat`, as
for a running program. Its peak is in the record alone, and is reported as
unavailable (`KAL_PINFO_MEMORY` absent), not as zero.

`tests/arch/runs.cpp` checks that a queried action leaves the word after its record
intact, starts a program and reads its status, and reads its peak only as stated.

## What 0.27.1 adds

**riscv64.** The kernel's riscv64 gate (`ecall`, the number in `a7`, the arguments in
`a0` to `a5`) beside aarch64's, over the one table of numbers both take from the
kernel's architecture-independent header; riscv64 has no `renameat`, and a rename
that replaces is `renameat2` without flags there (`okl::renameat`). The thread pointer
is `tp`, the storage beginning at it (variant I without a gap); `_start` sets the
global pointer before anything else; `clone` is the generic order. Its kernel's
records: the `O_DIRECTORY` and `O_NOFOLLOW` of the architecture-independent header,
which x86_64 and i386 take as well, and a handler's record without a restorer (the
kernel returns through its vDSO's `__vdso_rt_sigreturn`), which every unit builds
through `okl::handler_action`; the clock is the vDSO's `__vdso_clock_gettime`. A
sample and a fault report read the context's `pc`, `sp` and `s0`, and the frame chain
from the two words below each frame pointer. Published instructions are made visible
to the instruction path through `riscv_flush_icache`, the maintenance the kernel
offers as a call of its own (`kal_exec_publish`, `kal_exec_publish_part`).

**A frame chain without `process_vm_readv`.** A kernel built without
CROSS_MEMORY_ATTACH, and qemu's user-mode translator (measured with 8.2.2), answer
ENOSYS, and every sample and fault report then ended at its first frame. The words
of a frame pass through a pipe of the read's own instead, whose write answers EFAULT
for an address that cannot be read.

`tools/arch-check.sh` (formerly `tools/word32-check.sh`) builds the implementation
standalone for i386 and riscv64 and runs `tests/arch/runs.cpp`, i386 on the x86_64
machine and riscv64 under `qemu-riscv64`: a file past four gibibytes, a node's kind
and size, a directory made, opened and listed, a rename into it, a task with its own
thread-local storage, the clock, the processor time, a sample holding the frames
above the work, and published instructions run.

## What 0.27 changes (openkal 0.26)

**A start is bounded by the kernel alone** (clause 7.6). An argument vector or an
environment of more than 512 entries was refused and reported as
`kal_err_no_memory`; the constant guarded no buffer, since both vectors are
allocated at their measured size. It is removed: the kernel bounds bytes, a quarter
of the stack limit in all and 128 KiB for one string, and its refusal (`E2BIG`) is
reported as `kal_err_no_space`, where it was `kal_err_io`.
`tests/a_start_is_bounded_by_the_kernel_alone.cpp` starts a shell with 2,000
arguments, with 2,000 variables, and with a string of 200 KiB.

**A unit's reference names its process space exactly** (clause 7.18). A reference
held the text of `/proc/self/ns/pid`, and the kernel gives the number of a
namespace that has ended to a later one (measured: four namespaces made one after
another bore one number), so a reference from one was answered in the next from a
process group that had nothing to do with it. The reference (`L3`) adds the start
of the space's first program. A reference of another boot is `empty`, and so is
one whose number a program of another start now holds: a number is given again
only once no program holds it as its group. A reference of another space of this
boot is refused by `kal_process_job_open` with `kal_err_not_supported`, as is one
in the earlier form (`L2`), which does not say which space it was made in.
`KAL_PROCESS_PROP_JOB_OBSERVE` is claimed only where the boot's name, the space
and the caller's start can be read. `tests/a_unit_reference_names_its_boot_and_space.cpp`.

## What 0.26.3 corrects

**The processor time on i386.** The program's processor time and the monotonic
clock read for an observation were read from the sixty-four bit `clock_gettime`
into records of two words, so the seconds were taken as the fraction and the
fraction was lost; both read `okl::ktimespec`, the record that call writes.
`tests/word32/runs.cpp` measures the processor time of 50 ms of work.

**The specification by its minor version.** The manifest declares `openkal =
"^0.25.0"`: an implementation written against a patch release conforms to every
later patch of that minor version (openkal clause 8), and a consumer that names
one resolves with it.

## What 0.26.2 adds

**i386** (openkal 0.25.1, clause 5.5). The kernel's i386 gate (`int $0x80`, the sixth
argument in `ebp`) and its own table of numbers; where a call has a sixty-four bit
time form that form is used (`clock_gettime64`, `ppoll_time64`, `futex_time64`,
`utimensat_time64`, `clock_nanosleep_time64`), and the status of a node comes from
`statx`, so no answer ends in 2038. The calls whose arguments differ between
architectures --- a position in two words (`_llseek`, `mmap2`, `pread64`,
`ftruncate64`), `statfs64`, `O_LARGEFILE` --- are functions of `src/sys.h` that every
caller uses on every architecture. The thread pointer is a segment set by
`set_thread_area` and given to a new context by `clone`. A handle is a thirty-two
bit word there: seventeen bits of descriptor and fifteen of generation; a program's
handle carries its number and its kind, and an opened program's descriptor.
The kernel's records whose layout follows the word are read at the word's offsets:
`waitid`'s `siginfo_t` (its union at twelve, not sixteen), the signal set
(sixty-four bits, `rt_sigprocmask` refused four bytes), and a handler is installed
with `SA_SIGINFO` so the kernel builds the frame `rt_sigreturn` leaves.
`tools/word32-check.sh` builds the implementation standalone for i386 and runs
`tests/word32/runs.cpp`: a file past four gibibytes, a task with its own
thread-local storage, a sleep through the sixty-four bit clock. Measured locally
with the family built for `i686-linux-musl` (openkal-musl and openkal-llvm-runtime
for i386): the specification's conformance suite, `full,optional`, 408 held and
none did not, the five not observed being x86_64's five.

Also: one record of `rt_sigaction` (the mask is the kernel's sixty-four bit set; it
was declared three times with an `unsigned long` mask) and one return from a
handler (it was written twice).

## What 0.26.1 corrects

**A handle is retired before its descriptor is closed.** A connection, a listener
and a datagram socket were closed first and retired second. The kernel gives a
closed number to the next open in any context, so a file opened by another context
between the two took the number with the generation the socket's handle still had,
and the retire then made the file's handle stale: its stream was answered as zero,
which is standard input, its reads returned nothing of the file, and its descriptor
was never closed (#53; measured there at about 150 files a second on four
processors, and 94 in 3.4 million opens by this package's test). Every release is
now one function, which retires and then closes.

**One release closes.** The generation is advanced by a compare-and-exchange from
the value the handle carries, so a second release of the same word, in the same
context or another, closes nothing. It is read and advanced through the atomic
operations.

**A released handle's stream is no stream.** `kal_fs_stream` and `kal_net_stream`
answer a handle that names no live descriptor with a word no descriptor has, and a
transfer upon it reports `kal_err_invalid`. They answered zero.

## What 0.26 adds (openkal 0.25)

**A second name for a file** (`kal_fs_hard_link`) is `linkat` with no flags, so a
final link receives the name itself. `KAL_FS_PROP_HARD_LINKS` is claimed on the
formats whose names the kernel keeps and that store several names for one node
(ext2/3/4, btrfs, xfs, f2fs, tmpfs, overlay, bcachefs, zfs, ntfs, hfsplus), and not
on FAT, exFAT, read-only formats or a format this implementation does not know. A
directory is refused with `kal_err_is_directory` before the call, because the
kernel's own answer (`EPERM`) names a permission; two volumes are refused by the
kernel with `EXDEV`, which is reported as `kal_err_not_supported`.

**The requests to end are counted.** The handler adds one to the stop word for each
request, and one where the count would wrap to zero, in a single compare-and-exchange,
so two handlers that interrupt one another each count.

## Observable process units

The process interface provides the OpenKal 0.24 declared-unit operations.
References bind the original process-group identity to its birth, boot and
PID namespace. Retirement checks the live continuation before and after
membership migration; ambiguity reports `unknown`. No process registry is
installed.

## Why it does not use a C library

Version 0.4 of this implementation was written upon the C library of the host,
and that is a correct implementation of openkal. It is not a correct
implementation for every program above openkal, and the case where it fails is
the case the specification cares most about.

A C library ported onto openkal defines `write`, `malloc` and `open`. So does
the host's. Two definitions of one name cannot both be reached from one program,
so an implementation that calls the host's calls the ported one instead — and
the ported one calls openkal, which calls the implementation, which calls it
again. The recursion is unbounded and neither side reads as though anything is
wrong.

The remedy is not a linking arrangement. It is that an implementation which
sits beneath a C library must not depend upon one. This implementation contains
the kernel's calling convention and no reference to any C library symbol, and
CI asserts that by examining the undefined symbols of the objects it produces.

A second consequence is less obvious and equally binding. A structure passed to
the kernel has the kernel's layout, which is not the layout of the same-named
structure in any particular C library: musl's `struct stat` and glibc's differ,
and an implementation compiled against one and linked with the other would read
the wrong fields. The kernel's own layouts are therefore declared in `src/sys.h`.

The specification says an implementation may be built upon a C library, beneath
one, or without one. This is the first implementation that demonstrates the
second and third.

## Interfaces provided

Every interface of `SURFACE.txt`, `openkal.secret` among them from 0.27.4.
`openkal.prof` and `openkal.debug` are a loader's (clause 12.3) and are provided
to a program of this environment from 0.24 (openkal 0.23). `tools/check-surface.sh --complete` in the specification package
compares the exported names against `SURFACE.txt`.

## The stack a started context is given

Where this implementation creates a context (the `standalone` arrangement) it
maps the stack itself: 8 MiB unless more is asked for, which is the size the
host's own C library gives a thread, and a 256 KiB inaccessible guard beneath
it. The mapping is committed as it is touched, so the size costs address space
rather than memory. The guard is larger than one page because a frame of 69,008
bytes was measured in the C library above at `-O0`, and a frame larger than the
guard steps over it.

`kal_task_start_sized` (openkal 0.16) gives at least the size asked for and
never less than the default, so a C library that asks for its own smaller
default on every thread does not shrink what each one had. A request larger than
the address space is `kal_err_no_memory`. Where the program carries a runtime of
its own, the request is passed to that runtime.

## The region a context stands on

`kal_task_stack` reports the stack of the calling context, and this
implementation answers it from two different sources because the two
arrangements are told apart by who chose the stack.

Where this implementation creates the context it also allocates the region, so
the pair is recorded when the context begins and returned as it stands. That is
exact and costs nothing.

The context the program was started on has no such record, and its region is
measured. `RLIMIT_STACK` alone is not the answer: the limit is a policy and the
floor the kernel enforces is `mapping_end - RLIMIT_STACK`, where the mapping's
end is not the address the program's first instruction sees --- the kernel
places the arguments at the top of the mapping and moves the mapping's start
down by a random shift. A region computed from a stack pointer alone therefore
begins below the real floor, and below the real floor is where this system puts
the program's own libraries.

So the mapping is found by asking the kernel which pages are mapped, and the
floor is the higher of the two bounds the kernel itself applies: the limit
above, and one guard gap above the nearest mapping below, because the kernel
refuses to grow the stack to within `stack_guard_gap` of another mapping.

The gap is a kernel global this implementation cannot read, and the default of
256 pages is what is applied. A kernel booted with a larger gap stops the stack
above the base reported here, which is the direction a caller must not be wrong
in; a kernel booted with a smaller one is reported a region smaller than it
could have, which is the harmless direction.

Both bounds were measured rather than derived, on 6.8.0: a descending write
stopped at exactly `mapping_end - RLIMIT_STACK`, with one page below it
unwritable and one page above it writable; and with a page mapped by the test
itself inside the reservation, the same write stopped at exactly that page's end
plus 256 pages.

A program that carries a runtime of its own answers from that runtime instead
(`pthread_getattr_np`), because in that arrangement the runtime is what owns the
stacks and is what a program above openkal would ask for itself.

## What 0.24 adds (openkal 0.23)

**A region at an address.** `kal_exec_alloc_at` maps the region with
`MAP_FIXED_NOREPLACE`, which refuses rather than replaces what is there; a kernel
before 4.17 reads the flag as a hint, so a mapping placed elsewhere is released
and the request refused. `KAL_EXEC_PROP_PLACE` is claimed.

**A part sealed, a part read in.** `kal_exec_seal_part` is `mprotect` to read
only, and `mseal` for `KAL_EXEC_SEAL_FOREVER` where the kernel has it (6.10;
`KAL_EXEC_PROP_SEAL_FOREVER` is claimed by asking it once). `KAL_EXEC_MAP_PREFETCH`
is `MAP_POPULATE`; `KAL_EXEC_MAP_BTI` is `PROT_BTI` on arm64, claimed where the
kernel accepts it.

**A handle with less** (`kal_fs_dir_attenuate`): a table indexed by descriptor,
consulted by every operation of `openkal.fs` that takes a directory and empty in
a program that attenuates nothing. A read-only handle refuses every change; one
that states nothing changes answers absence from a listing it has read, within
a budget the resource preference sets; a recorded one appends `<kind><name>\0`
to its record in batches, and `e\0` at `kal_exit` or the C library's
destructors. A grant carries its rights in `KAL_GRANT_RIGHTS`, and its record
as a descriptor after the grants.

**Confinement** (`KAL_SPAWN_CONFINE`, `KAL_PROCESS_PROP_CONFINE`): Landlock ABI 3
or later, set in the started image before it is replaced. Earlier ABIs cannot
restrict file truncation, so confinement is not claimed and a request is
refused before starting a program. The grants are the rules, by their rights; the program's own file,
`/proc` and `/dev/null` are added, and `PR_SET_NO_NEW_PRIVS` is set.

## What 0.24.1 fixes

Confinement requires Landlock ABI 3, which can restrict both `truncate(2)` and
`open(2)` with `O_RDONLY | O_TRUNC`. ABI 1 and 2 restrict opening a file for
writing but cannot prevent these changes to a file in a read-only grant.
The ABI cache uses atomic accesses when several threads first query process
properties or start a program concurrently. The regression test opens an
existing granted file for reading, attempts both raw truncation operations,
and checks that its length remains unchanged.

**Observation.** A fault is reported on an alternate stack from
`/proc/self/maps` and the ELF symbol tables, and the program is then ended as
the kernel ends it. Samples are `ITIMER_PROF` and `SIGPROF` into a ring a
handler writes without a lock. Touches: a part recorded is made readable and
not executable, and the handler makes each page executable again at its first
execution and records it; a fault that is not a touch is reported, or passed
to the program's own handler. `kal_process_info` reports minor and major
faults (`getrusage`, `/proc/<pid>/stat`). `kal_memory_info` is `MemAvailable`
within the cgroup's `memory.max`; economy sets `PR_SET_THP_DISABLE`.

## What 0.23 adds (openkal 0.22)

**The null device at a position.** `KAL_SPAWN_NULL_IN`, `KAL_SPAWN_NULL_OUT` and
`KAL_SPAWN_NULL_ERR` place `/dev/null` at the started program's standard input,
output or error; `KAL_PROCESS_PROP_NULL_STREAMS` is claimed. The device is opened
in the started image before it is replaced, so the caller holds no descriptor for
it. A flag beside a stream at the same position is `kal_err_invalid`.

## What 0.22 adds (openkal 0.21)

**Instructions from a file.** `kal_exec_map_part` maps the file's pages over part
of a region (`mmap` with `MAP_FIXED`, private), read, or read and executed;
`KAL_EXEC_PROP_FILE` is claimed. A volume mounted without execution reports
`kal_err_not_supported`.

**An ended program's processor time.** `kal_process_info` reports `cpu_ns` of a
started program that has ended from the same record as its peak memory
(`waitid(WNOWAIT)`'s usage), until `kal_process_close` collects it.

**A program is started without copying this one.** `kal_process_spawn` starts the
program with `clone(CLONE_VM | CLONE_VFORK)` on a stack of its own, as a C
library's `posix_spawn` does, and every request is held until it is replaced; the
started image sets each handled request to its default before it takes the
caller's mask. A copy of the address space (`clone` with `SIGCHLD` alone) copied
the page tables of the whole program and made each page it wrote afterwards fault
again: 1.4 ms in the kernel and about 1 900 faults for each worker a language
server started.

**An enquiry and an open read the name once.** `kal_fs_info` and `kal_fs_open`
check the name and terminate it for the kernel in one pass, the volume each
enquiry asks about is read without a lock (a sequence read before and after the
slots), and the answer is written straight into the caller's structure: what an
enquiry costs beyond the kernel's own fell from 28 ns to 19 ns.

**A chunk of `kal_alloc` is carved as it is used.** A free list threaded through
each 1 MiB chunk when it was mapped made the whole chunk resident; six classes in
use made 6 MiB resident in every program. A block is now carved when it is
handed out. An alignment wider than 4096 bytes is mapped, as a block of a class
is aligned only to its size or to the page.

## What 0.21 adds (openkal 0.20)

**Transfers at an offset.** `kal_fs_read_at` and `kal_fs_write_at` are the
kernel's `pread64` and `pwrite64`: one call each, and the file's position is
neither used nor moved. A write at an offset to a file opened for appending lands
at the end, which is this kernel's answer and one the specification names.

**Regions.** `openkal.region` is provided. With the kernel's default treatment of
memory (`vm.overcommit_memory` 0 or 1) a reservation is a mapping usable at once
(`MAP_NORESERVE`), `kal_region_commit` makes no call, returning the backing is
`madvise(MADV_DONTNEED)` and discarding is `madvise(MADV_FREE)`;
`KAL_REGION_PROP_OVERCOMMIT` is claimed. Where the kernel charges memory when it
is mapped (`vm.overcommit_memory` 2), a reservation is inaccessible and uncharged,
backing is `mprotect`, and returning it is a fresh inaccessible mapping over the
part; the property is not claimed. The mode is read once from /proc.

**The clock without a system call.** `kal_time_monotonic` and `kal_time_wall`
call the `clock_gettime` the kernel places in every program (the vDSO, found
through `AT_SYSINFO_EHDR`), and the system call remains where there is none.

**A volume is asked once.** Whether a file may be started is a property of its
volume as well as of its node (`KAL_INFO_EXECUTABLE`), and the volume's answer
(`fstatfs`) is kept by the device number the node reports: a `stat` that wants the
field makes one system call, not two. Eight volumes are kept.

**What a program and a unit use.** `kal_process_info` reports `KAL_PINFO_MEMORY`:
`VmRSS` and `VmHWM` of /proc/<pid>/status for a running program, and for a
started program that has ended its peak from the record the kernel keeps until it
is collected. `kal_process_wait` therefore waits without collecting
(`waitid(WNOWAIT)`) and `kal_process_close` collects: a caller that waits and
never releases the handle leaves the program in the kernel's table until it ends
itself, which the handle's ownership (clause 6.7) already asked it not to do.
`kal_timeout_wait_process` waits on the program's descriptor (`pidfd_open`, 5.3
and later) instead of polling.

A unit is a process group, and its use is the sum over the entries of /proc
whose group is the unit's --- every program in it, including those its members
started. Every visible program's group is queried; resident memory is read for
matching programs. If the group query is refused, the same /proc record supplies
both membership and memory. Nothing is retained between observations.
`KAL_PROCESS_PROP_JOB_USAGE` is claimed.

**A limit on a unit is supervised.** `kal_process_job_limit` starts, with the
first limit, a context that observes the limited units and ends a unit with
SIGKILL when it sees its use over the limit: every 500 ms while the use is below
half the limit, 200 ms below four fifths, 100 ms above. The longest interval is
therefore 500 ms. A program a limit ended is reported by `kal_process_wait` with
`KAL_TERMINATED_LIMIT`. `KAL_PROCESS_PROP_JOB_LIMIT_SUPERVISED` is claimed and
`KAL_PROCESS_PROP_JOB_LIMIT_HARD` is not: the kernel's own ceiling is a control
group, a program may make one only where the hierarchy was delegated to it, and
whether it was is the service manager's record rather than the kernel's --- on an
ordinary desktop the program's own slice is writable and is not delegated. A
program that holds a delegation and wants the kernel's ceiling uses it directly.

## Conformance

The suite lives in the specification package and is the same suite every
implementation runs. That it is the same suite is the point: a conformance suite
that differed between implementations would be testing implementations rather
than the specification.

```bash
git clone https://github.com/mcpplibs/openkal .spec
bash .spec/tools/run-conformance.sh openkal-linux . full,optional
```

The suite's `secret` feature writes into the store it is given only when
`OPENKAL_CONFORMANCE_SECRET=1`, because a store is a user's own. A store of the
run's own --- a private bus and a scratch gnome-keyring (Debian and Ubuntu:
`dbus-daemon`, `gnome-keyring`) --- is what CI gives it:

```bash
eval "$(bash tools/scratch-secret-service.sh start /tmp/okl-secret)"
bash .spec/tools/run-conformance.sh openkal-linux . full,optional,secret
bash tools/scratch-secret-service.sh stop /tmp/okl-secret
```

This package's own `tests/` are additional, and examine the operations version
0.5 added rather than repeating what the shared suite already observes.

## The `standalone` feature

Whether this implementation is the whole of the program's environment.

openkal says nothing about what else a program contains, and there are two
arrangements. Ordinarily a program already carries a runtime of its own; that
runtime has already received control from the environment and already creates
execution contexts, and this implementation borrows both. That is the default.

Sometimes there is no such runtime — because the program supplies one itself, or
because it has none. Then nothing in the program has received control and
nothing creates contexts, and this implementation does both:

| | |
| --- | --- |
| the program entry | `_start`, which finds what the kernel left on the stack, establishes the thread pointer, and hands control to whatever the program calls its beginning |
| thread-local storage | a block per execution context, built from the program's own `PT_TLS` segment, installed through the register the processor reserves |
| execution contexts | `clone` directly |

The feature is a statement about the program, not a smaller or faster variant of
this implementation, and the consumer that knows which arrangement holds is the
one that declares it. `openkal-musl` declares it, because a program above a C
library carries no other runtime by construction.

## Points of interest for other implementations

**Allocation is not built upon a C library's allocator.** Clause 7.3 requires
that where the environment already provides an allocator, this one be built upon
it. The environment here is the kernel, and the kernel provides mappings rather
than an allocator, so `src/memory.cpp` supplies one. The hazard the clause names
is two claimants upon one region on a system whose heap grows by extending a
single region — that is, `brk`. Nothing here uses `brk`, so a program containing
both this allocator and a C library's has two allocators drawing on disjoint
mappings, and neither can shorten the other's.

**The working directory is reported under its own name.** `kal_fs_preopen(0)`
reports the absolute path rather than `"."`. A C library above openkal must both
resolve an absolute path and report one, and a name of `"."` leaves it able to
do only the first — which version 0.4 did, and which is why `getcwd` could not
have worked above it.

**A started program receives the three streams and its grants, and nothing
else.** Clause 7.13. Every source is first moved above the positions being
filled, so that placing one cannot overwrite another; everything above the
grants is then marked to close on replacement, including what the calling
program itself inherited (`close_range`, from Linux 5.11; `/proc/self/fd` or the
descriptor limit before it). The program is started through a descriptor for its
own file with `O_CLOEXEC`, and only a program that needs an interpreter --- a
`#!` script, or a `binfmt_misc` binary --- keeps that descriptor: the kernel
refuses such a program with `ENOENT` before the point of no return, and the start
is repeated with the flag cleared. Such a script observes `$0` as `/dev/fd/<n>`.

**Granted directories are named in the environment.** A grant arrives as a
descriptor at 3 and upward, and its name in the variable
`KAL_PREOPENS=<pid>{;<fd>,<len>,<name>}`, the arrangement of systemd's
`LISTEN_FDS` and `LISTEN_FDNAMES`. `<pid>` is written by the started process
itself, so a value inherited through a program that does not read it names no
one. A program started with grants enumerates exactly those directories, the
first of which is the directory it regards as the one it was started in; a
program started without them enumerates the working directory and `/`, as
before. A grant names directories to a program that confines itself to its
preopens; it does not confine a program that opens `/` on its own, which is the
environment's responsibility (clause 11, entry 6).

**Interruption is retried, not reported.** A caller cannot distinguish an
interrupted call from a genuine failure without knowledge of the platform, and
an implementation that reports it produces short transfers on any system that
delivers signals — a defect unlikely to appear during testing.

**Errors are translated through a table.** The kernel's values are mapped onto
the closed set the specification defines. Translation preserves the naturalness
requirement of clause 7.1; reconstructing a foreign namespace would not.

**Positioning is absent from `openkal.stream`, and its absence is confirmed
here.** Whether a stream can be repositioned is a property of the individual
descriptor: the same implementation succeeds for a regular file and fails for a
pipe. Had `openkal.stream` offered positioning, this implementation could
neither claim it honestly nor withhold it usefully.

**The compiler is not permitted to reach for a runtime the program may supply.**
The implementation is compiled without exceptions, without run-time type
information and without the stack protector, and the flags are attached to this package's own sources rather
than to the whole build: a module interface records the dialect it was compiled
under, so a translation unit compiled without exceptions cannot import one
compiled with them, and the conformance tests are consumers rather than parts of
the implementation. For the same reason the implementation includes the
specification's C headers rather than importing its modules.

The four names the compiler may emit calls to — `memcpy`, `memmove`, `memset`
and `memcmp` — are the exception a freestanding implementation is permitted to
require, and they cannot re-enter this implementation because they compute
rather than call.

## Architectures

`x86_64`, `aarch64` and `i386`. Adding one is `src/sys.h`: a calling convention, a
table of system-call numbers, the kernel's `struct stat` (or `statx`), the
functions for the calls whose arguments the architecture lays out otherwise, and
the thread-pointer convention in `src/tls.h`.

## Verification

`mcpp test` runs six suites. Five cover the interfaces; the sixth covers the
operations version 0.5 added, and each of its assertions is written so that it
can fail — the three conditions `kal_fs_open` exists to express are observed by
their effect rather than by a return value, because a truncation that did not
happen leaves a longer file while every call reports success.

## License

Apache-2.0.
