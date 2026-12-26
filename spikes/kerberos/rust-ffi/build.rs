fn main() {
    println!("cargo:rustc-link-lib=krb5");
    println!("cargo:rustc-link-lib=gssapi_krb5");
}
