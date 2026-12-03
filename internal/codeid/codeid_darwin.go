//go:build darwin && cgo

package codeid

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#ifndef LOCAL_PEERTOKEN
#define LOCAL_PEERTOKEN 0x006
#endif

#define VK_BUF 1024

// vk_fill reads what the signature of code says. code is a running process
// (a guest) or a file (a static code), as the caller made it.
static OSStatus vk_fill(SecStaticCodeRef code, char *hash, int hashLen, char *path, int pathLen, int *runtime) {
	CFDictionaryRef info = NULL;
	OSStatus st = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
	if (st != errSecSuccess) return st;
	st = errSecInternalError;
	CFDataRef unique = CFDictionaryGetValue(info, kSecCodeInfoUnique);
	CFNumberRef flags = CFDictionaryGetValue(info, kSecCodeInfoFlags);
	if (unique != NULL && CFDataGetLength(unique) * 2 + 1 <= hashLen) {
		const UInt8 *b = CFDataGetBytePtr(unique);
		for (CFIndex i = 0; i < CFDataGetLength(unique); i++) snprintf(hash + 2 * i, 3, "%02x", b[i]);
		int f = 0;
		if (flags != NULL) CFNumberGetValue(flags, kCFNumberIntType, &f);
		*runtime = (f & 0x10000) != 0; // CS_RUNTIME, kSecCodeSignatureRuntime
		st = errSecSuccess;
	}
	CFURLRef url = NULL;
	if (st == errSecSuccess && SecCodeCopyPath(code, kSecCSDefaultFlags, &url) == errSecSuccess && url != NULL) {
		if (!CFURLGetFileSystemRepresentation(url, true, (UInt8 *)path, pathLen)) path[0] = 0;
		CFRelease(url);
	}
	CFRelease(info);
	return st;
}

// vk_static reads the signature of the file at path, and checks that the
// file matches it.
static OSStatus vk_static(const char *path, char *hash, int hashLen, char *outPath, int pathLen, int *runtime) {
	CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), false);
	SecStaticCodeRef code = NULL;
	OSStatus st = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
	CFRelease(url);
	if (st != errSecSuccess) return st;
	st = SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSCheckAllArchitectures, NULL);
	if (st == errSecSuccess) st = vk_fill(code, hash, hashLen, outPath, pathLen, runtime);
	CFRelease(code);
	return st;
}

// vk_peer reads the signature of the process at the other end of a Unix
// socket. The audit token names the process itself, not a pid that another
// process can have next, and the check of validity asks the kernel whether
// the pages that run still match the signature.
static OSStatus vk_peer(int fd, char *hash, int hashLen, char *path, int pathLen, int *runtime) {
	audit_token_t token;
	socklen_t len = sizeof(token);
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) != 0 || len != sizeof(token)) return errSecParam;
	CFDataRef data = CFDataCreate(NULL, (const UInt8 *)&token, sizeof(token));
	const void *keys[] = {kSecGuestAttributeAudit};
	const void *vals[] = {data};
	CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	SecCodeRef code = NULL;
	OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code);
	CFRelease(attrs);
	CFRelease(data);
	if (st != errSecSuccess) return st;
	st = SecCodeCheckValidity(code, kSecCSDefaultFlags, NULL);
	if (st == errSecSuccess) st = vk_fill((SecStaticCodeRef)code, hash, hashLen, path, pathLen, runtime);
	CFRelease(code);
	return st;
}
*/
import "C"

import (
	"fmt"
	"net"
	"unsafe"
)

func result(st C.OSStatus, hash, path []C.char, runtime C.int, what string) (Identity, error) {
	if st != 0 {
		return Identity{}, fmt.Errorf("%s: Security framework status %d", what, int(st))
	}
	return Identity{CDHash: C.GoString(&hash[0]), Path: C.GoString(&path[0]), Runtime: runtime != 0}, nil
}

// Static reads the signature of a program file, and fails when the file does
// not match it or has none. setup pins this hash.
func Static(path string) (Identity, error) {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	hash, out := make([]C.char, C.VK_BUF), make([]C.char, C.VK_BUF)
	var runtime C.int
	st := C.vk_static(cpath, &hash[0], C.VK_BUF, &out[0], C.VK_BUF, &runtime)
	return result(st, hash, out, runtime, "code signature of "+path)
}

// OfPeer reads the signature of the program at the other end of a Unix
// socket, and fails when the running code does not match its signature. A
// peer with no signature is an error.
func OfPeer(c *net.UnixConn) (Identity, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Identity{}, err
	}
	hash, path := make([]C.char, C.VK_BUF), make([]C.char, C.VK_BUF)
	var runtime C.int
	var st C.OSStatus
	if err := raw.Control(func(fd uintptr) {
		st = C.vk_peer(C.int(fd), &hash[0], C.VK_BUF, &path[0], C.VK_BUF, &runtime)
	}); err != nil {
		return Identity{}, err
	}
	return result(st, hash, path, runtime, "code signature of the peer")
}
