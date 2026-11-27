use std::fs::File;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::process::{Command, Output, Stdio};

pub fn run_in_terminal(command: &mut Command, answers: &[u8]) -> Output {
    let (mut master_fd, mut slave_fd) = (-1, -1);
    // openpty initializes both descriptors with a normal terminal configuration.
    let result = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    // The successful openpty call transfers ownership of the descriptors.
    let mut master = unsafe { File::from_raw_fd(master_fd) };
    let slave = unsafe { File::from_raw_fd(slave_fd) };
    let child = command
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    master.write_all(answers).unwrap();
    // End the input so an unexpected prompt receives EOF instead of hanging.
    master.write_all(b"\x04").unwrap();
    child.wait_with_output().unwrap()
}
