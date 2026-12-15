//! Limits on the TCP connections themselves, below HTTP.
//!
//! The request limiter only runs once a whole request has arrived, and `axum::serve` has no timeout
//! of its own, so a client that opens a connection and sends one header byte every few seconds held
//! a file descriptor for as long as it liked (measured: 2000 such connections, none closed in five
//! minutes, descriptors growing one for one). The 0.1.12 audit found it.
//!
//! * `MCP_MAX_CONNECTIONS` (default 1024): connections held open at once. Past it, `accept` waits
//!   and one warning a minute says so on stderr.
//! * `MCP_MAX_CONNECTIONS_PER_IP` (default max(8, MCP_MAX_CONNECTIONS / 8); with `MCP_TRUST_PROXY`
//!   set, MCP_MAX_CONNECTIONS, because then every connection comes from the proxy): connections
//!   from one TCP peer address. A new connection past it closes that address's longest-idle
//!   connection; if none of them is idle, the new one is closed. The peer is the TCP address, never
//!   `X-Forwarded-For`, which the client writes. Without this, one client holding every slot and
//!   sending `GET /health` on each every few seconds kept the server answering nobody else.
//! * `MCP_CONN_TIMEOUT_SECS` (default 120): the time a started request has to produce its first
//!   response byte, and the time a response may make no progress while the client is not reading.
//!   A client that dribbles a request, or pipelines requests and never reads the answers, is closed
//!   after it.
//! * A connection waiting for its next request (keep-alive, or never used) is closed after 15 s, or
//!   after the budget if that is shorter.
//! * No connection takes a new request after ten budgets, however active it is. The lifetime ends a
//!   connection only between requests: a request whose first byte arrived in time finishes under its
//!   own budget (so at most one budget past the lifetime), and a response written within one
//!   keep-alive wait of the end carries `Connection: close`, so the client opens a new connection
//!   instead of sending its next request into one that is about to close. Until 0.1.15 the lifetime
//!   cut whatever was in progress: a 48-hour soak lost four or five responses every ten minutes, some
//!   of them for queries that had run and were audited as allowed.
//!
//! The request clock is deliberately "time to first response byte", not "time to finish the
//! headers": below HTTP there is no telling where the headers end, and the response is the one
//! event that proves the request was complete. Legitimate requests stay well inside it because
//! the start-up check refuses a budget that does not exceed `statement_timeout` by more than 10 s.

use axum::serve::Listener;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, Instant, Sleep};

pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 1024;
pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 120;
/// How long a connection may wait for its next request.
pub(crate) const KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
/// The hard ceiling on a connection's life, in budgets.
pub(crate) const LIFETIME_BUDGETS: u32 = 10;

pub(crate) fn max_connections() -> usize {
    std::env::var("MCP_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_MAX_CONNECTIONS)
}

pub(crate) fn max_per_ip() -> usize {
    let max = max_connections();
    let trust = std::env::var("MCP_TRUST_PROXY").is_ok_and(|v| v == "1" || v == "true");
    std::env::var("MCP_MAX_CONNECTIONS_PER_IP")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(if trust { max } else { (max / 8).max(8) })
        .min(max)
}

pub(crate) fn timeout() -> Duration {
    Duration::from_secs(
        std::env::var("MCP_CONN_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|n| *n > 0)
            .unwrap_or(DEFAULT_TIMEOUT_SECS),
    )
}

/// The peer address as the handlers see it. `axum` only implements `Connected` for its own listener,
/// and the orphan rule keeps us from adding that for `SocketAddr`, so the address travels in a
/// wrapper of ours that dereferences to it. It also carries the moment from which the connection's
/// responses must say it is closing (see [`close_near_end_of_life`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Peer {
    addr: SocketAddr,
    last_call: Instant,
}

impl std::ops::Deref for Peer {
    type Target = SocketAddr;
    fn deref(&self) -> &SocketAddr {
        &self.addr
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, Limited>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, Limited>) -> Self {
        Peer {
            addr: *stream.remote_addr(),
            last_call: stream.io().last_call,
        }
    }
}

/// Middleware: a response written when the connection has less than one keep-alive wait left to live
/// says `Connection: close`, and hyper closes the connection once it has been sent. Without it the
/// lifetime ended the connection under the client — mid-response, or just as the client sent its next
/// request on a connection it had every reason to think was open.
pub(crate) async fn close_near_end_of_life(
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<Peer>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut resp = next.run(req).await;
    if Instant::now() >= peer.last_call {
        resp.headers_mut().insert(
            axum::http::header::CONNECTION,
            axum::http::HeaderValue::from_static("close"),
        );
    }
    resp
}

/// The three clocks of a connection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clocks {
    /// first response byte after a request starts; progress of a response the client is not reading
    pub(crate) budget: Duration,
    /// waiting for the next request
    pub(crate) idle: Duration,
    /// whole life, whatever it does
    pub(crate) lifetime: Duration,
}

impl Clocks {
    pub(crate) fn from_budget(budget: Duration) -> Self {
        Self {
            budget,
            idle: KEEPALIVE_IDLE.min(budget),
            lifetime: budget * LIFETIME_BUDGETS,
        }
    }
}

/// What the listener knows about one open connection, shared with the stream that owns it.
struct Slot {
    id: u64,
    /// milliseconds since the listener started, at the last byte read or written
    last_active: AtomicU64,
    /// a request has started and no response byte has gone out yet
    busy: AtomicBool,
    /// the listener asked this connection to close to make room
    evicted: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Slot {
    fn evict(&self) {
        self.evicted.store(true, Ordering::SeqCst);
        if let Some(w) = self.waker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            w.wake();
        }
    }
}

type Table = Arc<Mutex<HashMap<IpAddr, Vec<Arc<Slot>>>>>;

/// Says something on stderr at most once a minute per kind, so an operator sees why connections
/// are waiting or being closed, and a flood cannot turn into a flood of log lines.
struct Warner {
    last: Mutex<HashMap<&'static str, std::time::Instant>>,
}

impl Warner {
    fn warn(&self, kind: &'static str, msg: impl FnOnce() -> String) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        if last
            .get(kind)
            .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60))
        {
            return;
        }
        last.insert(kind, now);
        eprintln!("{}", msg());
    }
}

pub(crate) struct Limited {
    inner: TcpListener,
    permits: Arc<Semaphore>,
    max: usize,
    per_ip: usize,
    clocks: Clocks,
    table: Table,
    epoch: Instant,
    next_id: u64,
    warner: Arc<Warner>,
}

impl Limited {
    pub(crate) fn new(inner: TcpListener, max: usize, per_ip: usize, clocks: Clocks) -> Self {
        Self {
            inner,
            permits: Arc::new(Semaphore::new(max)),
            max,
            per_ip: per_ip.clamp(1, max.max(1)),
            clocks,
            table: Arc::new(Mutex::new(HashMap::new())),
            epoch: Instant::now(),
            next_id: 0,
            warner: Arc::new(Warner {
                last: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Makes room for one more connection from `ip`. Returns false when the address is at its cap
    /// and every one of its connections is in the middle of a request.
    fn admit(&self, ip: IpAddr) -> bool {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let mine = table.entry(ip).or_default();
        if mine.len() < self.per_ip {
            return true;
        }
        let victim = mine
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.busy.load(Ordering::SeqCst))
            .min_by_key(|(_, s)| s.last_active.load(Ordering::SeqCst))
            .map(|(i, _)| i);
        let per_ip = self.per_ip;
        match victim {
            Some(i) => {
                mine.swap_remove(i).evict();
                self.warner.warn("per-ip-evict", || {
                    format!(
                        "connections: {ip} holds MCP_MAX_CONNECTIONS_PER_IP ({per_ip}) connections; \
                         closing its longest-idle one for each new one (shown once a minute)"
                    )
                });
                true
            }
            None => {
                self.warner.warn("per-ip-refuse", || {
                    format!(
                        "connections: {ip} holds MCP_MAX_CONNECTIONS_PER_IP ({per_ip}) busy \
                         connections; refusing its new ones (shown once a minute)"
                    )
                });
                false
            }
        }
    }
}

impl Listener for Limited {
    type Io = Guarded;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // The permit is taken BEFORE accepting, so a full table leaves new connections in the
            // kernel's backlog instead of in our descriptor table.
            let permit = match self.permits.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    let max = self.max;
                    self.warner.warn("global-full", || {
                        format!(
                            "connections: MCP_MAX_CONNECTIONS ({max}) are open; new connections \
                             wait in the kernel backlog until one closes (shown once a minute)"
                        )
                    });
                    self.permits
                        .clone()
                        .acquire_owned()
                        .await
                        .expect("the connection semaphore is never closed")
                }
            };
            let (stream, addr) = loop {
                match self.inner.accept().await {
                    Ok(pair) => break pair,
                    // EMFILE and friends: back off instead of spinning.
                    Err(_) => sleep(Duration::from_millis(100)).await,
                }
            };
            if !self.admit(addr.ip()) {
                drop(stream);
                continue;
            }
            self.next_id += 1;
            let slot = Arc::new(Slot {
                id: self.next_id,
                last_active: AtomicU64::new(self.epoch.elapsed().as_millis() as u64),
                busy: AtomicBool::new(false),
                evicted: AtomicBool::new(false),
                waker: Mutex::new(None),
            });
            self.table
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(addr.ip())
                .or_default()
                .push(slot.clone());
            let io = Guarded::new(
                stream,
                permit,
                self.clocks,
                slot,
                self.table.clone(),
                addr.ip(),
                self.epoch,
            );
            return (io, addr);
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// A `TcpStream` with the clocks described above, holding its slot until it is dropped.
pub(crate) struct Guarded {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
    clocks: Clocks,
    timer: Pin<Box<Sleep>>,
    /// after this, no new request is taken; one already started may finish
    end_of_life: Instant,
    /// end of life plus one budget: the connection closes whatever it is doing
    hard_end: Instant,
    /// responses from here on say `Connection: close` (one keep-alive wait before the end of life)
    last_call: Instant,
    /// A request has started and no response byte has gone out yet.
    receiving: bool,
    /// Bytes of an interim `1xx` response (`100 Continue`) still to be written. They do not end the
    /// request: its body comes after them.
    interim_left: usize,
    /// The idle clock is running (the server is waiting for the next request).
    idle_armed: bool,
    slot: Arc<Slot>,
    table: Table,
    ip: IpAddr,
    epoch: Instant,
}

impl Guarded {
    fn new(
        inner: TcpStream,
        permit: OwnedSemaphorePermit,
        clocks: Clocks,
        slot: Arc<Slot>,
        table: Table,
        ip: IpAddr,
        epoch: Instant,
    ) -> Self {
        let now = Instant::now();
        let end_of_life = now + clocks.lifetime;
        Self {
            inner,
            _permit: permit,
            clocks,
            timer: Box::pin(tokio::time::sleep_until(
                (now + clocks.idle).min(end_of_life),
            )),
            end_of_life,
            hard_end: end_of_life + clocks.budget,
            last_call: end_of_life.checked_sub(clocks.idle).unwrap_or(now),
            receiving: false,
            interim_left: 0,
            idle_armed: true,
            slot,
            table,
            ip,
            epoch,
        }
    }

    /// Restarts the clock at `d` from now, never past the hard end (the end of life plus one budget:
    /// only a request started before the end of life can be running then).
    fn restart(&mut self, d: Duration) {
        let at = (Instant::now() + d).min(self.hard_end);
        self.timer.as_mut().reset(at);
    }

    fn touch(&self) {
        self.slot
            .last_active
            .store(self.epoch.elapsed().as_millis() as u64, Ordering::SeqCst);
    }

    /// The checks every Pending goes through: evicted, out of time. Registers the waker with both
    /// the timer and the slot, so either can end the wait.
    fn must_close(&mut self, cx: &mut Context<'_>) -> Option<io::Error> {
        if self.slot.evicted.load(Ordering::SeqCst) {
            return Some(closed(
                "connection closed to make room for a newer one from the same address",
            ));
        }
        *self.slot.waker.lock().unwrap_or_else(|e| e.into_inner()) = Some(cx.waker().clone());
        if self.slot.evicted.load(Ordering::SeqCst) {
            return Some(closed(
                "connection closed to make room for a newer one from the same address",
            ));
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            return Some(timed_out());
        }
        None
    }

    /// The checks a Ready result goes through: a connection that never waits still ages. Past the
    /// end of life only a request already started may still be read or answered (see `poll_read`),
    /// and nothing at all past the hard end.
    fn past_end(&self) -> Option<io::Error> {
        if self.slot.evicted.load(Ordering::SeqCst) {
            return Some(closed(
                "connection closed to make room for a newer one from the same address",
            ));
        }
        (Instant::now() >= self.hard_end).then(timed_out)
    }
}

impl Drop for Guarded {
    fn drop(&mut self) {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mine) = table.get_mut(&self.ip) {
            mine.retain(|s| s.id != self.slot.id);
            if mine.is_empty() {
                table.remove(&self.ip);
            }
        }
    }
}

/// The length of the interim response at the start of `data` (`HTTP/1.x 1xx ...\r\n\r\n`), or 0.
/// `101 Switching Protocols` is final: after it the connection is no longer HTTP. A head not
/// complete within `data` counts as final, which is what every response was until 0.1.15.
fn interim_len(data: &[u8]) -> usize {
    let interim = data.len() > 12
        && data.starts_with(b"HTTP/1.")
        && data[8] == b' '
        && data[9] == b'1'
        && &data[9..12] != b"101";
    if !interim {
        return 0;
    }
    data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(0, |i| i + 4)
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "connection exceeded its time budget",
    )
}

fn closed(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, msg)
}

impl AsyncRead for Guarded {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.past_end() {
            return Poll::Ready(Err(e));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    // A new request after the end of life is not taken. One that started before it
                    // (`receiving`) goes on under its budget, and so does a response still being
                    // written, whose reads only look for the client hanging up.
                    if !this.receiving && Instant::now() >= this.end_of_life {
                        return Poll::Ready(Err(timed_out()));
                    }
                    this.touch();
                    this.idle_armed = false;
                    // Bytes arrived. If we were idle, the clock now runs against the first response
                    // byte; if a request was already in progress it keeps running from where it was,
                    // so dribbling one byte at a time buys nothing.
                    if !this.receiving {
                        this.receiving = true;
                        this.slot.busy.store(true, Ordering::SeqCst);
                        this.restart(this.clocks.budget);
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                // Waiting for a request with none in progress: the short keep-alive clock, started
                // once, from the first wait.
                if !this.receiving && !this.idle_armed {
                    this.idle_armed = true;
                    let at = (Instant::now() + this.clocks.idle).min(this.timer.deadline());
                    this.timer.as_mut().reset(at);
                }
                match this.must_close(cx) {
                    Some(e) => Poll::Ready(Err(e)),
                    None => Poll::Pending,
                }
            }
        }
    }
}

impl AsyncWrite for Guarded {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.past_end() {
            return Poll::Ready(Err(e));
        }
        match Pin::new(&mut this.inner).poll_write(cx, data) {
            Poll::Ready(Ok(n)) if n > 0 => {
                // An interim response (`100 Continue` to `Expect: 100-continue`) is not the answer:
                // the client sends the body only after it, so the request is still in progress and
                // its clock keeps running from the first byte. Ending the request here refused a
                // body that arrived after the end of life, and restarting the clock would have
                // given a dribbled body a second budget.
                let interim = if this.interim_left > 0 {
                    this.interim_left
                } else if this.receiving {
                    interim_len(data)
                } else {
                    0
                };
                if interim > 0 {
                    this.touch();
                    if n <= interim {
                        this.interim_left = interim - n;
                        return Poll::Ready(Ok(n));
                    }
                    // The rest of this write is the final response.
                    this.interim_left = 0;
                }
                // A response byte went out: the request was whole. The clock now measures the
                // progress of the response; a client that stops reading stalls it.
                this.touch();
                this.receiving = false;
                this.idle_armed = false;
                this.slot.busy.store(false, Ordering::SeqCst);
                this.restart(this.clocks.budget);
                Poll::Ready(Ok(n))
            }
            Poll::Pending => match this.must_close(cx) {
                Some(e) => Poll::Ready(Err(e)),
                None => Poll::Pending,
            },
            r => r,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => match this.must_close(cx) {
                Some(e) => Poll::Ready(Err(e)),
                None => Poll::Pending,
            },
            r => r,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn pair(budget_ms: u64, max: usize) -> (Limited, TcpStream, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let lim = Limited::new(
            l,
            max,
            max,
            Clocks::from_budget(Duration::from_millis(budget_ms)),
        );
        let client = TcpStream::connect(addr).await.unwrap();
        (lim, client, addr)
    }

    #[tokio::test]
    async fn a_client_that_dribbles_a_request_is_cut_off_after_the_budget() {
        let (mut lim, mut client, _) = pair(400, 8).await;
        let (mut io, _) = lim.accept().await;
        client.write_all(b"POST /mcp HTTP/1.1\r\n").await.unwrap();
        let writer = tokio::spawn(async move {
            // one header byte at a time, never finishing: what a slow-connection attack does
            for _ in 0..40 {
                if client.write_all(b"X").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let started = std::time::Instant::now();
        let mut buf = [0u8; 64];
        let err = loop {
            match io.read(&mut buf).await {
                Ok(0) => panic!("closed without a timeout"),
                Ok(_) => continue,
                Err(e) => break e,
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(1500));
        writer.abort();
    }

    #[tokio::test]
    async fn an_idle_connection_is_closed_and_a_served_one_gets_a_fresh_clock() {
        let (mut lim, mut client, _) = pair(300, 8).await;
        let (mut io, _) = lim.accept().await;
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(io.read(&mut buf).await.unwrap(), 4);
        tokio::time::sleep(Duration::from_millis(200)).await;
        io.write_all(b"pong").await.unwrap(); // response out: the clock restarts
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.write_all(b"ping").await.unwrap();
        assert_eq!(io.read(&mut buf).await.unwrap(), 4, "still alive 400ms in");
        let err = io.read(&mut buf).await.unwrap_err(); // now idle past the budget
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn past_the_cap_accept_waits_until_a_slot_frees() {
        let (mut lim, _c1, addr) = pair(5_000, 1).await;
        let (first, _) = lim.accept().await;
        let _c2 = TcpStream::connect(addr).await.unwrap();
        let waited = tokio::time::timeout(Duration::from_millis(300), lim.accept()).await;
        assert!(
            waited.is_err(),
            "second accept must wait while the slot is held"
        );
        drop(first);
        let again = tokio::time::timeout(Duration::from_millis(500), lim.accept()).await;
        assert!(again.is_ok(), "and proceed once it is released");
    }

    async fn listener(max: usize, per_ip: usize, clocks: Clocks) -> (Limited, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        (Limited::new(l, max, per_ip, clocks), addr)
    }

    fn clocks(budget_ms: u64, idle_ms: u64, life_ms: u64) -> Clocks {
        Clocks {
            budget: Duration::from_millis(budget_ms),
            idle: Duration::from_millis(idle_ms),
            lifetime: Duration::from_millis(life_ms),
        }
    }

    /// R2 of the 0.1.12 review: one address holding every slot. Past its own cap, its oldest idle
    /// connection makes room for the new one, so a newcomer from that address (a health check,
    /// another client behind the same NAT) is still served.
    #[tokio::test]
    async fn past_the_per_address_cap_the_longest_idle_connection_makes_room() {
        let (mut lim, addr) = listener(64, 2, clocks(5_000, 5_000, 50_000)).await;
        let _c1 = TcpStream::connect(addr).await.unwrap();
        let (mut io1, _) = lim.accept().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _c2 = TcpStream::connect(addr).await.unwrap();
        let (mut io2, _) = lim.accept().await;
        let reader1 = tokio::spawn(async move {
            let mut b = [0u8; 4];
            io1.read(&mut b).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _c3 = TcpStream::connect(addr).await.unwrap();
        let third = tokio::time::timeout(Duration::from_millis(500), lim.accept()).await;
        assert!(third.is_ok(), "the third connection must be accepted");
        let r1 = tokio::time::timeout(Duration::from_millis(500), reader1)
            .await
            .expect("the oldest idle connection must be closed promptly")
            .unwrap();
        assert_eq!(r1.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        // the second one is untouched
        let mut b = [0u8; 4];
        let r2 = tokio::time::timeout(Duration::from_millis(200), io2.read(&mut b)).await;
        assert!(r2.is_err(), "the newer connection must stay open");
        assert_eq!(lim.table.lock().unwrap().get(&addr.ip()).unwrap().len(), 2);
    }

    /// When every connection of the address is mid-request, nothing is cut short: the newcomer goes.
    #[tokio::test]
    async fn at_the_cap_with_every_connection_busy_the_new_one_is_refused() {
        let (mut lim, addr) = listener(64, 1, clocks(5_000, 5_000, 50_000)).await;
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        let (mut io1, _) = lim.accept().await;
        c1.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let mut b = [0u8; 64];
        assert!(io1.read(&mut b).await.unwrap() > 0); // a request is in progress
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        let waited = tokio::time::timeout(Duration::from_millis(300), lim.accept()).await;
        assert!(
            waited.is_err(),
            "the busy connection's address gets no new slot"
        );
        let n = tokio::time::timeout(Duration::from_millis(500), c2.read(&mut b))
            .await
            .expect("the refused connection is closed, not left hanging");
        assert_eq!(n.unwrap_or(0), 0);
        // and once the request is answered, the address may connect again
        io1.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let _c3 = TcpStream::connect(addr).await.unwrap();
        let again = tokio::time::timeout(Duration::from_millis(500), lim.accept()).await;
        assert!(again.is_ok());
    }

    /// Different addresses do not share the cap (checked on the table, since a test has one address).
    #[tokio::test]
    async fn the_cap_is_per_address() {
        let (lim, _) = listener(64, 1, clocks(5_000, 5_000, 50_000)).await;
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        lim.table
            .lock()
            .unwrap()
            .entry(a)
            .or_default()
            .push(Arc::new(Slot {
                id: 1,
                last_active: AtomicU64::new(0),
                busy: AtomicBool::new(true),
                evicted: AtomicBool::new(false),
                waker: Mutex::new(None),
            }));
        assert!(!lim.admit(a), "a is at its cap and busy");
        assert!(lim.admit(b), "b has nothing open");
    }

    /// After a response, waiting for the next request runs on the short keep-alive clock, not the
    /// request budget.
    #[tokio::test]
    async fn a_keep_alive_connection_is_closed_on_the_idle_clock() {
        let (mut lim, addr) = listener(8, 8, clocks(3_000, 200, 30_000)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let (mut io, _) = lim.accept().await;
        c.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 8];
        assert_eq!(io.read(&mut b).await.unwrap(), 4);
        io.write_all(b"pong").await.unwrap();
        let started = std::time::Instant::now();
        let err = io.read(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_millis(1_500),
            "{:?}",
            started.elapsed()
        );
    }

    /// R3 of the 0.1.12 review: a client that never reads stalls the server's writes, and the clock
    /// used to be looked at only while reading.
    #[tokio::test]
    async fn a_client_that_does_not_read_is_closed_within_the_budget() {
        let (mut lim, addr) = listener(8, 8, clocks(400, 400, 60_000)).await;
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.set_recv_buffer_size(4096).unwrap();
        let _c = sock.connect(addr).await.unwrap();
        let (mut io, _) = lim.accept().await;
        let chunk = vec![b'x'; 64 * 1024];
        let started = std::time::Instant::now();
        let err = loop {
            match tokio::time::timeout(Duration::from_secs(5), io.write_all(&chunk)).await {
                Ok(Ok(())) => continue,
                Ok(Err(e)) => break e,
                Err(_) => panic!("a write stalled past 5 s without the budget closing it"),
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    /// However busy, a connection ends at its lifetime.
    #[tokio::test]
    async fn an_always_busy_connection_still_ends_at_its_lifetime() {
        let (mut lim, addr) = listener(8, 8, clocks(400, 400, 1_000)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let (mut io, _) = lim.accept().await;
        let started = std::time::Instant::now();
        let mut b = [0u8; 8];
        let err = loop {
            if c.write_all(b"ping").await.is_err() {
                break None;
            }
            match io.read(&mut b).await {
                Ok(_) => {}
                Err(e) => break Some(e),
            }
            if let Err(e) = io.write_all(b"pong").await {
                break Some(e);
            }
            let _ = c.read(&mut b).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(started.elapsed() < Duration::from_secs(3), "never closed");
        };
        assert_eq!(err.unwrap().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_millis(900));
    }

    /// A request that starts just before the end of life is no longer cut: its bytes keep arriving
    /// after it, and it is closed only by its own budget, one budget past the lifetime at most.
    #[tokio::test]
    async fn a_request_dribbled_from_just_before_the_end_of_life_runs_on_its_own_budget() {
        let (mut lim, addr) = listener(8, 8, clocks(400, 600, 600)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let (mut io, _) = lim.accept().await;
        let started = std::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let writer = tokio::spawn(async move {
            for _ in 0..40 {
                if c.write_all(b"X").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let mut b = [0u8; 64];
        let mut got = 0;
        let err = loop {
            match io.read(&mut b).await {
                Ok(0) => panic!("closed without a timeout"),
                Ok(n) => got += n,
                Err(e) => break e,
            }
        };
        let took = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(got > 3, "bytes after the end of life were read: {got}");
        assert!(
            took >= Duration::from_millis(800),
            "cut at the lifetime: {took:?}"
        );
        assert!(
            took < Duration::from_millis(1_400),
            "past one budget: {took:?}"
        );
        writer.abort();
    }

    /// The listener as `run_http` builds it, with one route that sleeps `?ms` before answering.
    async fn http_server(c: Clocks) -> SocketAddr {
        use axum::extract::Query;
        async fn slow(Query(q): Query<HashMap<String, u64>>) -> &'static str {
            tokio::time::sleep(Duration::from_millis(q.get("ms").copied().unwrap_or(0))).await;
            "done"
        }
        let (lim, addr) = listener(8, 8, c).await;
        let app = axum::Router::new()
            .route(
                "/",
                axum::routing::get(slow).post(|b: String| async move { b }),
            )
            .layer(axum::middleware::from_fn(close_near_end_of_life));
        tokio::spawn(async move {
            axum::serve(lim, app.into_make_service_with_connect_info::<Peer>())
                .await
                .unwrap()
        });
        addr
    }

    /// One keep-alive request; returns the lower-cased head and the body.
    async fn get(c: &mut TcpStream, ms: u64) -> io::Result<(String, Vec<u8>)> {
        c.write_all(format!("GET /?ms={ms} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await?;
        let mut raw = Vec::new();
        let mut b = [0u8; 1024];
        let end = loop {
            if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let n = c.read(&mut b).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            raw.extend_from_slice(&b[..n]);
        };
        let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map(|v| v.trim().parse().unwrap())
            .unwrap();
        let mut body = raw[end..].to_vec();
        while body.len() < len {
            let n = c.read(&mut b).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            body.extend_from_slice(&b[..n]);
        }
        Ok((head, body))
    }

    /// The 0.1.15 fix. A request that arrives just before the end of life and is answered after it
    /// gets its whole response, marked `Connection: close`, and only then does the socket close.
    /// Earlier responses on the same connection keep it open.
    #[tokio::test]
    async fn a_request_started_just_before_the_end_of_life_is_answered_then_closed() {
        let addr = http_server(clocks(2_000, 300, 1_000)).await;
        let started = std::time::Instant::now();
        let mut c = TcpStream::connect(addr).await.unwrap();
        let (head, body) = get(&mut c, 0).await.unwrap();
        assert!(!head.contains("connection: close"), "{head}");
        assert_eq!(body, b"done");
        tokio::time::sleep(Duration::from_millis(850).saturating_sub(started.elapsed())).await;
        let (head, body) = get(&mut c, 400)
            .await
            .expect("the response must arrive whole");
        assert!(
            started.elapsed() > Duration::from_millis(1_000),
            "answered after the end of life"
        );
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert!(head.contains("connection: close"), "{head}");
        assert_eq!(body, b"done");
        let mut b = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_millis(500), c.read(&mut b))
            .await
            .expect("the server closes after the response");
        assert_eq!(n.unwrap_or(0), 0);
    }

    /// A client that never pauses still loses the connection, cleanly: every request it sent is
    /// answered, the last answer says `Connection: close`, and the end comes within one budget of the
    /// lifetime.
    #[tokio::test]
    async fn an_always_busy_http_connection_is_recycled_without_losing_a_response() {
        let addr = http_server(clocks(500, 200, 1_000)).await;
        let started = std::time::Instant::now();
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut served = 0;
        loop {
            let (head, body) = get(&mut c, 30).await.expect("no request may be lost");
            assert_eq!(body, b"done");
            served += 1;
            if head.contains("connection: close") {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(3), "never closed");
        }
        let mut b = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_millis(500), c.read(&mut b))
            .await
            .expect("the server closes after the response");
        assert_eq!(n.unwrap_or(0), 0);
        let took = started.elapsed();
        assert!(served > 5, "{served}");
        assert!(took >= Duration::from_millis(800), "{took:?}");
        assert!(took < Duration::from_millis(1_500), "{took:?}");
    }

    /// `Expect: 100-continue` just before the end of life: `100 Continue` is not the answer, so the
    /// body that follows after the end of life is still part of the request, and the final response
    /// arrives whole with `Connection: close`.
    #[tokio::test]
    async fn a_body_sent_after_100_continue_past_the_end_of_life_is_still_taken() {
        let addr = http_server(clocks(2_000, 300, 1_000)).await;
        let started = std::time::Instant::now();
        let mut c = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_, body) = get(&mut c, 0).await.unwrap();
        assert_eq!(body, b"done");
        tokio::time::sleep(Duration::from_millis(850).saturating_sub(started.elapsed())).await;
        c.write_all(
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
        let mut b = [0u8; 1024];
        let n = c.read(&mut b).await.unwrap();
        assert!(
            b[..n].starts_with(b"HTTP/1.1 100 Continue"),
            "{}",
            String::from_utf8_lossy(&b[..n])
        );
        tokio::time::sleep(Duration::from_millis(1_150).saturating_sub(started.elapsed())).await;
        c.write_all(b"hello")
            .await
            .expect("the body is still wanted");
        let mut raw = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), c.read(&mut b)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => raw.extend_from_slice(&b[..n]),
                Ok(Err(e)) => panic!("{e}"),
                Err(_) => panic!("the server did not close after the response"),
            }
        }
        let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 200"), "{text}");
        assert!(text.contains("connection: close"), "{text}");
        assert!(text.ends_with("\r\n\r\nhello"), "{text}");
    }

    /// Writing `100 Continue` neither ends the request nor restarts its clock: a body dribbled after
    /// it is cut one budget after the request's first byte.
    #[tokio::test]
    async fn an_interim_response_does_not_give_a_dribbled_body_a_second_budget() {
        let (mut lim, addr) = listener(8, 8, clocks(500, 500, 60_000)).await;
        let mut c = TcpStream::connect(addr).await.unwrap();
        let (mut io, _) = lim.accept().await;
        c.write_all(b"POST / HTTP/1.1\r\nExpect: 100-continue\r\n\r\n")
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let mut b = [0u8; 256];
        assert!(io.read(&mut b).await.unwrap() > 0);
        tokio::time::sleep(Duration::from_millis(300)).await;
        io.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .unwrap();
        assert!(
            io.slot.busy.load(Ordering::SeqCst),
            "still a request in progress"
        );
        let writer = tokio::spawn(async move {
            for _ in 0..40 {
                if c.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let err = loop {
            match io.read(&mut b).await {
                Ok(0) => panic!("closed without a timeout"),
                Ok(_) => continue,
                Err(e) => break e,
            }
        };
        let took = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(took < Duration::from_millis(750), "{took:?}");
        writer.abort();
    }

    #[test]
    fn only_a_complete_1xx_head_other_than_101_is_interim() {
        assert_eq!(interim_len(b"HTTP/1.1 100 Continue\r\n\r\n"), 25);
        assert_eq!(
            interim_len(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200"),
            25
        );
        assert_eq!(interim_len(b"HTTP/1.1 101 Switching Protocols\r\n\r\n"), 0);
        assert_eq!(interim_len(b"HTTP/1.1 200 OK\r\n\r\n"), 0);
        assert_eq!(interim_len(b"HTTP/1.1 100 Cont"), 0);
    }
}
