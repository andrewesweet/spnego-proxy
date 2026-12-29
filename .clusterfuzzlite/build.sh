#!/bin/bash -eu

cd "$SRC/spnego-proxy"

# compile_native_go_fuzzer_v2 rewrites targets through this shim. It publishes no
# semver tags, so a pseudo-version is pinned for reproducible builds.
GO118_FUZZ_BUILD_VERSION=v0.0.0-20250520111509-a70c2aa677fa
go install "github.com/AdamKorcz/go-118-fuzz-build@${GO118_FUZZ_BUILD_VERSION}"
go get "github.com/AdamKorcz/go-118-fuzz-build/testing@${GO118_FUZZ_BUILD_VERSION}"

PKG=github.com/andrewesweet/spnego-proxy/internal/proxy

# The v1 entrypoint does not write $OUT/fuzzer_function_names.json. Without it the
# OSS-Fuzz coverage runner matches no test and reports 0% coverage.
compile_native_go_fuzzer_v2 "$PKG" FuzzNoProxyMatch            fuzz_no_proxy_match
compile_native_go_fuzzer_v2 "$PKG" FuzzUpstreamResponseFraming fuzz_upstream_response_framing
compile_native_go_fuzzer_v2 "$PKG" FuzzReadThroughInterim      fuzz_read_through_interim
compile_native_go_fuzzer_v2 "$PKG" FuzzConnectPortChain        fuzz_connect_port_chain
compile_native_go_fuzzer_v2 "$PKG" FuzzSameHost                fuzz_same_host
compile_native_go_fuzzer_v2 "$PKG" FuzzIPAllowlistChain        fuzz_ip_allowlist_chain
compile_native_go_fuzzer_v2 "$PKG" FuzzContentLengthValues     fuzz_content_length_values
compile_native_go_fuzzer_v2 "$PKG" FuzzHeaderByteValidators    fuzz_header_byte_validators
compile_native_go_fuzzer_v2 "$PKG" FuzzFastHeadsMatchGeneralPath fuzz_fast_heads_match_general_path
compile_native_go_fuzzer_v2 "$PKG" FuzzPathOctets              fuzz_path_octets
compile_native_go_fuzzer_v2 "$PKG" FuzzKDCReply                fuzz_kdc_reply

shopt -s nullglob
seeds=(internal/proxy/testdata/fuzz/FuzzNoProxyMatch/*)
shopt -u nullglob
if [ ${#seeds[@]} -gt 0 ]; then
  zip -j "$OUT/fuzz_no_proxy_match_seed_corpus.zip" "${seeds[@]}"
fi
