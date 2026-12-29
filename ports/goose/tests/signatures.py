#!/usr/bin/env python3
"""Prints a C++ program that compiles only if each foreign function is declared in
Goose with the sizes of the C headers: signatures.py FILE.goose...

An integer has the size of the parameter, and signed or not is not compared. A u64
may stand for a pointer. A reference stands for a pointer, and one to an integer
for a pointer to a number of that size, to a pointer or to a struct.
"""
import re
import sys

HEADERS = """arpa/inet.h fcntl.h krb5.h netdb.h netinet/in.h openssl/err.h openssl/ssl.h openssl/x509v3.h poll.h profile.h
pthread.h resolv.h signal.h stdlib.h string.h sys/epoll.h sys/eventfd.h sys/mman.h sys/resource.h sys/socket.h sys/stat.h
sys/uio.h termios.h unistd.h""".split()
SIZES = {"u8": 1, "i32": 4, "u32": 4, "i64": 8, "u64": 8}
CHECK = """
// MIT exports this one, but no header has it (lib/krb5/os/toffset.c).
extern "C" krb5_error_code krb5_set_debugging_time(krb5_context, krb5_timestamp, krb5_int32);
template <class T> struct Is { static constexpr bool pointer = false; static constexpr int to = 0; };
template <class T> constexpr int size_to() {
    if constexpr (__is_void(T) || __is_function(T) || __is_class(T) || __is_union(T) || __is_array(T)) return -1;
    else return sizeof(T);
}
template <class T> struct Is<T *> { static constexpr bool pointer = true; static constexpr int to = size_to<T>(); };
// size 0: any pointer. A negative size: a pointer to a number of that size.
template <class T> constexpr bool fits(int size) {
    if constexpr (__is_void(T)) return size == 100;
    else if (size == 100) return true;
    else if (size > 0) return sizeof(T) == size && (size == 8 || !Is<T>::pointer) && !__is_class(T);
    else return Is<T>::pointer && (size == 0 || Is<T>::to == -1 || Is<T>::to == -size);
}
template <class R, class... A, class... S> constexpr bool match(R (*)(A...), int result, S... sizes) {
    if constexpr (sizeof...(A) != sizeof...(S)) return false;
    else return fits<R>(result) && (fits<A>(sizes) && ...);
}
template <class R, class... A, class... S> constexpr bool match(R (*)(A..., ...), int result, S... sizes) {
    int all[] = {sizes..., 0};
    int k = 0;
    return sizeof...(S) >= sizeof...(A) && fits<R>(result) && (fits<A>(all[k++]) && ...);
}
template <class R, class... A, class... S> constexpr bool match(R (*)(A...) noexcept, int result, S... sizes) {
    return match((R (*)(A...))nullptr, result, sizes...);
}
template <class R, class... A, class... S> constexpr bool match(R (*)(A..., ...) noexcept, int result, S... sizes) {
    return match((R (*)(A..., ...))nullptr, result, sizes...);
}
// What must not fit: a wrong result, a wrong width, a missing argument, a number for a pointer, and a wrong target.
static_assert(match(&SSL_read, 4, 8, 0, 4));
static_assert(!match(&SSL_read, 8, 8, 0, 4) && !match(&SSL_read, 4, 8, 0, 8) && !match(&SSL_read, 4, 8, 0));
static_assert(!match(&SSL_read, 4, 4, 0, 4) && !match(&ERR_get_error, 4) && !match(&recv, 4, 4, 0, 8, 4));
static_assert(!match(&getsockopt, 4, 4, 4, 4, 0, -8) && match(&getsockopt, 4, 4, 4, 4, 0, -4));
"""

# string.h of C++ has two of some functions, for const and not. The library has one.
OVERLOADED = {"memchr": "static_cast<const void *(*)(const void *, int, size_t) noexcept>(&memchr)"}


def size(kind):
    kind = kind.replace("const ", "").strip()
    if kind.endswith("&"):
        # Bytes and structs of Goose stand for any memory. layout.c compares the structs.
        return -SIZES.get(kind[:-1], 0) if kind[:-1] != "u8" else 0
    return SIZES[kind]


def main():
    print("#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif")
    for h in HEADERS:
        print(f"#include <{h}>")
    print(CHECK)
    n = 0
    for path in sys.argv[1:]:
        inside = False
        for line in open(path):
            inside = inside or line.startswith("extern ")
            for name, args, result, symbol in re.findall(r'\bfn (\w+)\((.*?)\)(?: -> (\w+))?(?: = "(\w+)")?;', line) if inside else ():
                sizes = [size(a.split(":", 1)[1]) for a in args.split(",") if a.strip()]
                c = symbol or name
                print(f'static_assert(match({OVERLOADED.get(c, "&" + c)}, {", ".join(map(str, [size(result) if result else 100, *sizes]))}), "{path}: {name}");')
                n += 1
            if inside and line.rstrip().endswith("}"):
                inside = False
    print(f"// {n} functions")


main()
