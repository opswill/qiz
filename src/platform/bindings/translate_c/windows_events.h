// Declares Windows IOCP socket readiness notification APIs for Zig translate-c.
#pragma once

#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A00000A
#include <winsock2.h>
#include <windows.h>
