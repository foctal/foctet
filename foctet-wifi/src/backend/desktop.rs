//! One bounded command slot. Closing the command queue interrupts pending I/O.
use super::*;
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpStream},
};
enum Command {
    Read(u64),
    Write(u64, Vec<u8>),
}
struct Job {
    done: Receiver<Result<()>>,
    tx: Sender<Command>,
    socket: Arc<Mutex<Option<TcpStream>>>,
}
impl Session for Job {
    fn read(&self, id: u64) -> Result<()> {
        self.tx
            .try_send(Command::Read(id))
            .map_err(|_| WifiError::Closed)
    }
    fn write(&self, id: u64, data: &[u8]) -> Result<()> {
        self.tx
            .try_send(Command::Write(id, data.to_vec()))
            .map_err(|_| WifiError::Closed)
    }
    fn stopped(&self) -> Option<Receiver<Result<()>>> {
        Some(self.done.clone())
    }
    fn stop(&self) -> Result<()> {
        self.tx.close();
        let socket = self.socket.lock().unwrap().take();
        if let Some(s) = socket {
            let _ = s.shutdown(Shutdown::Both);
        }
        Ok(())
    }
}
fn serve(
    mut stream: TcpStream,
    port: &Port,
    rx: &Receiver<Command>,
    socket: &Mutex<Option<TcpStream>>,
) -> Result<()> {
    stream.set_nonblocking(false).map_err(|_| WifiError::Io)?;
    stream.set_nodelay(true).map_err(|_| WifiError::Io)?;
    *socket.lock().unwrap() = Some(stream.try_clone().map_err(|_| WifiError::Io)?);
    port.tcp_ready();
    while let Ok(cmd) = rx.recv_blocking() {
        port.check()?;
        match cmd {
            Command::Read(id) => {
                let mut data = vec![0; BLOCK];
                let n = stream.read(&mut data).map_err(|_| WifiError::Io)?;
                data.truncate(n);
                port.complete(id, data);
            }
            Command::Write(id, b) => {
                stream.write_all(&b).map_err(|_| WifiError::Io)?;
                port.complete(id, vec![]);
            }
        }
    }
    Ok(())
}
fn worker(
    port: Port,
    task: impl FnOnce(&Port, &Receiver<Command>, &Mutex<Option<TcpStream>>) -> Result<()>
    + Send
    + 'static,
) -> Result<Box<dyn Session>> {
    let (tx, rx) = bounded(1);
    let socket = Arc::new(Mutex::new(None));
    let (complete, done) = bounded(1);
    let job = Job {
        done,
        tx,
        socket: socket.clone(),
    };
    std::thread::Builder::new()
        .spawn(move || {
            if let Err(e) = task(&port, &rx, &socket) {
                port.fail(e)
            }
            let _ = complete.try_send(Ok(()));
        })
        .map_err(|_| WifiError::Busy)?;
    Ok(Box::new(job))
}
#[cfg(any(test, feature = "test-util"))]
pub(crate) struct Loopback;
#[cfg(any(test, feature = "test-util"))]
impl Backend for Loopback {
    fn start(&self, mode: Mode, port: Port) -> Result<Box<dyn Session>> {
        worker(port, move |p, rx, s| {
            let stream = match mode {
                Mode::Host(_) => {
                    let listener =
                        std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|_| WifiError::Io)?;
                    listener.set_nonblocking(true).map_err(|_| WifiError::Io)?;
                    let number = listener.local_addr().map_err(|_| WifiError::Io)?.port();
                    // Synthetic link metadata is confined to this injected backend.
                    p.bound(
                        Link {
                            ssid: Zeroizing::new("loopback".into()),
                            password: Zeroizing::new("test-only".into()),
                            endpoint: Endpoint::Address([10, 0, 0, 1].into(), number),
                        },
                        None,
                    );
                    loop {
                        p.check()?;
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(2))
                            }
                            _ => return Err(WifiError::Io),
                        }
                    }
                }
                Mode::Join(
                    _,
                    _,
                    Link {
                        endpoint: Endpoint::Address(_, n),
                        ..
                    },
                ) => {
                    p.consent();
                    p.verified_path(None);
                    TcpStream::connect(("127.0.0.1", n)).map_err(|_| WifiError::Io)?
                }
                _ => return Err(WifiError::Unsupported),
            };
            serve(stream, p, rx, s)
        })
    }
}

#[cfg(all(feature = "native", any(target_os = "linux", windows)))]
#[path = "radio.rs"]
mod radio;
#[cfg(all(feature = "native", any(target_os = "linux", windows)))]
pub(super) use radio::Native;
