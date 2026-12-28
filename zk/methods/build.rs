// SPDX-License-Identifier: Apache-2.0
//! Builds the guest in RISC Zero's Docker image, so that the ELF and its
//! image ID are the same wherever this is built. A build on the host's own
//! toolchain gives an image ID that depends on the directory it is built in,
//! and a verifier who built it elsewhere would refuse every receipt.
use risc0_build::{DockerOptionsBuilder, GuestOptionsBuilder};
use std::collections::HashMap;
use std::path::Path;

fn main() {
    // The build context is `zk/`: the guest and the checker it depends on.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let docker = DockerOptionsBuilder::default()
        .root_dir(root)
        .build()
        .expect("docker options");
    let options = GuestOptionsBuilder::default()
        .use_docker(docker)
        .build()
        .expect("guest options");
    risc0_build::embed_methods_with_options(HashMap::from([("interval", options)]));
}
