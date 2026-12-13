#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![windows_subsystem = "console"]

mod distro;
mod setup;
mod wsl;

dotrs::entry!(setup::run);
