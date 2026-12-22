"""OpenVPN 2.6 CMake build for the phone: REX_ANDROID=ON builds the Android flavour (TARGET_ANDROID: the app opens the
VPN interface and hands it over on the management socket), without DCO / libnl / libcap-ng. REX_NODCO=ON: a plain
Linux build without DCO (only used for testing)."""
import sys
p = sys.argv[1] + '/CMakeLists.txt'
s = open(p).read()
def R(a, b):
    global s
    assert a in s, a
    s = s.replace(a, b, 1)
R('option(UNSUPPORTED_BUILDS "Allow unsupported builds" OFF)',
  'option(UNSUPPORTED_BUILDS "Allow unsupported builds" OFF)\noption(REX_ANDROID "Android flavour" OFF)\noption(REX_NODCO "Linux without DCO" OFF)')
R('if (${CMAKE_SYSTEM_NAME} STREQUAL "Linux")\n    set(TARGET_LINUX YES)',
  'if (REX_ANDROID)\n    add_compile_definitions(TARGET_ANDROID)\n    set(HAVE_CMSGHDR YES)\n    set(HAVE_LINUX_TYPES_H 1)\nelseif (${CMAKE_SYSTEM_NAME} STREQUAL "Linux")\n    set(TARGET_LINUX YES)')
R('    set(ENABLE_LINUXDCO YES)\n', '    if (NOT REX_NODCO)\n    set(ENABLE_LINUXDCO YES)\n    endif ()\n')
R('    set(ENABLE_DCO YES)\n    set(HAVE_CMSGHDR YES)', '    if (NOT REX_NODCO)\n    set(ENABLE_DCO YES)\n    endif ()\n    set(HAVE_CMSGHDR YES)')
R('    if (${CMAKE_SYSTEM_NAME} STREQUAL "Linux")\n        pkg_search_module(libcapng',
  '    if (${CMAKE_SYSTEM_NAME} STREQUAL "Linux" AND NOT REX_ANDROID AND NOT REX_NODCO)\n        pkg_search_module(libcapng')
open(p, 'w').write(s)
print('patched', p)
# Upstream's CMake template never defines HAVE_NETINET_TCP_H, so TCP_NODELAY is missing ("No kernel support"):
# every small packet then waits (Nagle). Define it: lower ping on TCP OpenVPN.
h = sys.argv[1] + '/config.h.cmake.in'
t = open(h).read()
assert '#undef HAVE_NETINET_TCP_H' in t
open(h, 'w').write(t.replace('#undef HAVE_NETINET_TCP_H', '#define HAVE_NETINET_TCP_H 1'))
print('patched', h)
