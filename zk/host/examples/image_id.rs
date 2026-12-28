// SPDX-License-Identifier: Apache-2.0
//! Prints the image ID of the guest as this build made it, for
//! `IMAGE_ID` in `host/src/lib.rs`: `cargo run --release --example image_id`.
fn main() {
    println!("{:#010x?}", cll_interval_methods::INTERVAL_ID);
}
