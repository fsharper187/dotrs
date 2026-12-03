#![no_std]
#![no_main]
#![windows_subsystem = "console"]

mod setup;

dotrs::entry!(setup::run);
