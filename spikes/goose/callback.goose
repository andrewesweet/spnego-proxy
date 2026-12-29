// A callback: C gets the address of a Goose function. The runtime refuses the call.
import std;
extern "libc.so.6" {
    fn dlsym(lib: u64, name: const u8&) -> u64;
    fn qsort(xs: i32&, n: u64, size: u64, compare: u64);
}
export fn compare(a: const i32&, b: const i32&) -> i32 { a - b }
fn main() {
    let name = "compare\0";
    let f = dlsym(0, name[0]);
    print("address known: ", f != 0);
    var xs: i32[4] = [4, 2, 3, 1];
    qsort(xs[0], 4, 4, f);
    print(xs);
}
