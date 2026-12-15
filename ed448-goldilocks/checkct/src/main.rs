#![cfg_attr(ed448_goldilocks_checkct, no_std)]
#![cfg_attr(ed448_goldilocks_checkct, no_main)]

#[cfg(ed448_goldilocks_checkct)]
include!("../driver/src/main.rs");

#[cfg(not(ed448_goldilocks_checkct))]
fn main() -> std::process::ExitCode {
    eprintln!("Run `cargo checkct run --dir ed448-goldilocks` from the workspace root.");
    std::process::ExitCode::FAILURE
}
