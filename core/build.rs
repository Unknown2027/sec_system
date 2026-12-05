use tonic_build;

fn main() {
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile(&["proto/core.proto"], &["proto"])
        .expect("falha ao gerar código gRPC de proto/core.proto");
}