fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir");
    let resource = std::path::Path::new(&manifest_dir)
        .join("assets")
        .join("kitty.res");

    if resource.exists() {
        println!("cargo:rerun-if-changed={}", resource.display());
        println!("cargo:rerun-if-changed=assets/kitty.ico");
        println!("cargo:rerun-if-changed=assets/kitty.rc");
        println!("cargo:rustc-link-arg-bins={}", resource.display());
    }
}
