// Windows ws2def.h translate-c compatibility shim for SCOPE_ID bitfield unions.
//
// mingw-w64's ws2def.h defines SCOPE_ID with an anonymous bitfield struct inside
// a union, which Zig's translate-c lowers to opaque and breaks embedding structs
// such as ngtcp2_transport_params on Windows targets. Providing the ABI-identical
// ULONG layout under _WS2DEF_ keeps translate-c native across all targets.
#ifndef QIZ_WS2DEF_COMPAT_H
#define QIZ_WS2DEF_COMPAT_H

#ifdef _WIN32

#ifndef _WS2DEF_
#define _WS2DEF_
#endif

typedef enum _SCOPE_LEVEL {
    ScopeLevelInterface = 1,
    ScopeLevelLink = 2,
    ScopeLevelSubnet = 3,
    ScopeLevelAdmin = 4,
    ScopeLevelSite = 5,
    ScopeLevelOrganization = 8,
    ScopeLevelGlobal = 14,
    ScopeLevelCount = 16
} SCOPE_LEVEL;

typedef struct _SCOPE_ID {
    unsigned long Value;
} SCOPE_ID, *PSCOPE_ID;

#endif // _WIN32

#endif // QIZ_WS2DEF_COMPAT_H
