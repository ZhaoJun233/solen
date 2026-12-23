//! Exercise the actual terminal line discipline as well as redirected stdin.
#![cfg(unix)]

#[test]
fn control_token_rejects_echoing_terminal_before_read_and_accepts_pipe() {
    let status = std::process::Command::new("python3")
        .args([
            "-I",
            "-c",
            r"
import os, pty, secrets, select, subprocess, sys, tempfile, termios
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    config = Path(tmp) / 'config.toml'
    args = [sys.argv[1], 'init', '--non-interactive', '--owner', 'cli-owner',
            '--config', config, '--data-dir', Path(tmp) / 'data', '--control-token-stdin']
    master, slave = pty.openpty()
    try:
        assert os.isatty(slave) and termios.tcgetattr(slave)[3] & termios.ECHO
        # Withhold input entirely. Any attempt to read the terminal would block.
        tty = subprocess.run(args, stdin=slave, capture_output=True, timeout=10)
        assert tty.returncode != 0 and b'refusing terminal input' in tty.stderr
        assert not select.select([master], [], [], 0)[0]
        assert not list(Path(tmp).iterdir())
    finally:
        os.close(master)
        os.close(slave)
    token = secrets.token_hex(24).encode('ascii')
    pipe = subprocess.run(args, input=token + bytes([10]), capture_output=True, timeout=30)
    assert pipe.returncode == 0 and config.is_file()
    assert token not in pipe.stdout + pipe.stderr + config.read_bytes()
",
            env!("CARGO_BIN_EXE_solen"),
        ])
        .status()
        .expect("run Python PTY probe");
    assert!(status.success());
}
