use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub struct PublicTunnel {
    pub public_url: String,
    pub provider: &'static str,
    child: Child,
}

impl PublicTunnel {
    /// Opens an instant zero-account public HTTPS tunnel to `127.0.0.1:<local_port>`.
    /// Prefers `cloudflared` (Cloudflare Quick Tunnel) when present, falling back to
    /// an ephemeral `ssh -R` reverse tunnel via `localhost.run`.
    pub fn start(local_port: u16) -> Result<Self, String> {
        if let Ok(t) = start_cloudflared(local_port) {
            return Ok(t);
        }
        start_ssh_localhost_run(local_port)
    }

    pub fn close(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for PublicTunnel {
    fn drop(&mut self) {
        self.close();
    }
}

fn start_cloudflared(local_port: u16) -> Result<PublicTunnel, String> {
    let mut child = Command::new("cloudflared")
        .args([
            "tunnel",
            "--no-autoupdate",
            "--url",
            &format!("http://127.0.0.1:{local_port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cloudflared unavailable: {e}"))?;

    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "missing cloudflared stderr".to_owned())?;
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(url) = extract_https_url(&line, "trycloudflare.com") {
                let _ = tx.send(url);
                break;
            }
        }
    });

    match rx.recv_timeout(Duration::from_secs(12)) {
        Ok(url) => Ok(PublicTunnel {
            public_url: url,
            provider: "Cloudflare Quick Tunnel",
            child,
        }),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err("cloudflared timed out waiting for trycloudflare.com URL".into())
        }
    }
}

fn start_ssh_localhost_run(local_port: u16) -> Result<PublicTunnel, String> {
    let mut child = Command::new("ssh")
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ExitOnForwardFailure=yes",
            "-R",
            &format!("80:127.0.0.1:{local_port}"),
            "nokey@localhost.run",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("ssh fallback unavailable: {e}"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing ssh stdout".to_owned())?;
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(url) = extract_https_url(&line, ".lhr.life") {
                let _ = tx.send(url);
                break;
            }
        }
    });

    match rx.recv_timeout(Duration::from_secs(12)) {
        Ok(url) => Ok(PublicTunnel {
            public_url: url,
            provider: "localhost.run SSH Tunnel",
            child,
        }),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err("public tunnel timed out (install `cloudflared` or verify outbound SSH)".into())
        }
    }
}

fn extract_https_url(line: &str, domain_hint: &str) -> Option<String> {
    let idx = line.find("https://")?;
    let rest = &line[idx..];
    let url: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '|' && *c != '"' && *c != '\'')
        .collect();
    if url.contains(domain_hint) {
        Some(url.trim_end_matches('/').to_owned())
    } else {
        None
    }
}
