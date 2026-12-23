fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/sbxd.proto");
    println!("cargo:rerun-if-changed=proto/started_service.proto");

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &["proto/sbxd.proto", "proto/started_service.proto"],
            &["proto"],
        )?;
    Ok(())
}
