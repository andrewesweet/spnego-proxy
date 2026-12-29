// The version that the build has set. An empty one is a development build.
import std;
namespace version;

const TAG = "";
const COMMIT = "";

fn describe(tag: const u8[:], commit: const u8[:]) -> u8[>..] {
    if tag.len == 0 { return str("spnego-proxy version (devel)"); }
    if commit.len == 0 { return str("spnego-proxy version ", tag); }
    return str("spnego-proxy version ", tag, " (commit ", commit[..min(commit.len, 7)], ")");
}

fn text() -> u8[>..] { return describe(TAG, COMMIT); }
