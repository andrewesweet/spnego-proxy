fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SPNEGO_PROXY_VERSION");
    println!("cargo:rerun-if-env-changed=SPNEGO_PROXY_COMMIT");
    println!("cargo:rustc-link-lib=krb5");
    println!("cargo:rustc-link-lib=gssapi_krb5");
}
