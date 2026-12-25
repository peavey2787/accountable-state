//! On Apple targets the C library's install name is `@rpath/libgv_capi.dylib`, the usual name for
//! a library shipped beside its host. Without it the linker records the absolute path of the build
//! output, which leaks the build directory into the released library and makes two builds of the
//! same tree differ.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libgv_capi.dylib");
    }
}
