#include "sys.h"
#include "internal.h"

// What this implementation says about itself before it is used.
//
// NOT AN INTERFACE, AND SO NOT CONDITIONAL ON ONE. Every conforming
// implementation exports both names; clause 3.2's closure is of the set of core
// INTERFACES, and these provide no resource. A consumer that is linked learns an
// interface's absence from the linker, and one bound at load or across a
// boundary has no linker to ask --- so it asks here, before it calls anything.
//
// Both are constants on this implementation, which is what the specification
// says the cheap answer should be.
extern "C" {

kal_u64 kal_version(void) { return KAL_VERSION; }

kal_u64 kal_interfaces(void) {
    // Every interface this implementation provides. It is written out rather
    // than derived, because a word derived from what happens to be linked would
    // report a facility as present when the linker had merely kept it.
    return KAL_IFACE_ABORT  | KAL_IFACE_STREAM   | KAL_IFACE_MEMORY
         | KAL_IFACE_ENV    | KAL_IFACE_TIME     | KAL_IFACE_RANDOM
         | KAL_IFACE_FS     | KAL_IFACE_PROCESS  | KAL_IFACE_TASK
         | KAL_IFACE_EXEC   | KAL_IFACE_TERMINAL | KAL_IFACE_LINK
         | KAL_IFACE_DATAGRAM | KAL_IFACE_SPACE  | KAL_IFACE_TIMEOUT
         | KAL_IFACE_MAP      | KAL_IFACE_REGION
         // openkal.prof and openkal.debug for a program of this environment
         // (0.23): samples and a fault's report (observe.cpp).
         | KAL_IFACE_PROF     | KAL_IFACE_DEBUG
         // 0.27.4 (openkal 0.26.2): the Secret Service over the session bus.
         | KAL_IFACE_SECRET
         ;
}

// Each interface's properties, from the unit that implements it (openkal 0.27).
kal_uintptr kal_props(kal_u64 iface) {
    if (iface == KAL_IFACE_RANDOM)   return okl_random_props();
    if (iface == KAL_IFACE_TIME)     return okl_time_props();
    if (iface == KAL_IFACE_PROCESS)  return okl_process_props();
    if (iface == KAL_IFACE_TASK)     return okl_task_props();
    if (iface == KAL_IFACE_EXEC)     return okl_exec_props();
    if (iface == KAL_IFACE_SPACE)    return okl_space_props();
    if (iface == KAL_IFACE_REGION)   return okl_region_props();
    if (iface == KAL_IFACE_PROF)     return okl_prof_props();
    if (iface == KAL_IFACE_DEBUG)    return okl_debug_props();
    if (iface == KAL_IFACE_DATAGRAM) return okl_datagram_props();
    if (iface == KAL_IFACE_LINK)     return okl_net_props() | KAL_LINK_PROP_ADDRESS | KAL_LINK_PROP_STREAM_HANDLES;
    return 0;
}

}
