fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let files = ["../Sources/route_snapshot.c", "../Sources/status.c"];
        for file in files {
            println!("cargo:rerun-if-changed={file}");
        }
        cc::Build::new().files(files).compile("cm_network");
    }
}
