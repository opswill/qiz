// Strips compiler pragma macros from BoringSSL headers so Zig translate-c can parse them.
#pragma once

#include <openssl/base.h>

#undef OPENSSL_MSVC_PRAGMA
#define OPENSSL_MSVC_PRAGMA(arg)

#undef OPENSSL_GNUC_CLANG_PRAGMA
#define OPENSSL_GNUC_CLANG_PRAGMA(arg)

#undef OPENSSL_CLANG_PRAGMA
#define OPENSSL_CLANG_PRAGMA(arg)

#undef OPENSSL_BEGIN_ALLOW_DEPRECATED
#define OPENSSL_BEGIN_ALLOW_DEPRECATED

#undef OPENSSL_END_ALLOW_DEPRECATED
#define OPENSSL_END_ALLOW_DEPRECATED
