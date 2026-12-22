//! A file the cache does not have, passed on to its visitors while it is
//! read from the origin and stored (the zone setting `cache_stream_miss`;
//! otherwise a visitor gets the first byte once the file is here whole).
//!
//! One task reads the origin's answer as fast as it comes, into memory; the
//! visitor who asked, and those who ask for the same file meanwhile, each
//! read from there at their own pace. When it is there whole it is stored,
//! and only then do the visitors get its last bytes: whoever has seen the
//! end of a file finds it in the cache.
//!
//! - What is stored, and who may have it, is decided as for every other
//!   answer before this begins; an answer that breaks off is not stored, and
//!   its visitors' downloads break off with it (they were told its length).
//! - With nobody left who reads it, the origin is not read on.
//! - Only answers of announced length, from [`FROM`] bytes: a small one is
//!   there at once anyway, and can still become an error page.

use super::cache::{self, Cache, FillGuard, Kept, Moment};
use super::{chunked, vary, Body, BoxError};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Frame;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Response, StatusCode};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// Files from this size on are passed on while they are stored.
pub const FROM: u64 = 256 * 1024;
/// The most a visitor is handed at a time.
const PIECE: usize = 128 * 1024;

struct State {
    /// What is there, in blocks of [`Filling::block`] bytes, and the one being filled.
    blocks: Vec<Bytes>,
    tail: Vec<u8>,
    /// How much of it may be read.
    told: usize,
    /// Set when no more comes: it is stored, or why it broke off.
    end: Option<Result<(), String>>,
    readers: usize,
    /// Readers that wait for more.
    waiting: HashMap<u64, Waker>,
    next: u64,
}

/// An answer on its way from the origin into the cache.
pub struct Filling {
    status: StatusCode,
    headers: HeaderMap,
    zone_id: String,
    url: String,
    /// When the origin was asked for it (see [`Cache::moment`]).
    moment: Moment,
    len: usize,
    block: usize,
    state: Mutex<State>,
    /// The last reader left.
    left: tokio::sync::Notify,
    /// Its share of the memory for answers being stored, held until the last reader is done.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// What an answer is stored with, once it is there.
pub struct Keep {
    pub cache: Arc<Cache>,
    pub key: String,
    pub ttl: Duration,
    /// In chunks (see crate::edge::chunked), or as one entry.
    pub chunks: bool,
    /// Where the answer varies by request headers: the URL's own key, the names, and what this request has of them.
    pub varies: Option<(String, Vec<String>, vary::Asked)>,
}

impl Keep {
    async fn store(self, f: &Filling, blocks: &[Bytes]) -> Kept {
        let kept = if self.chunks {
            let object = chunked::Object { key: &self.key, status: f.status, headers: &f.headers, ttl: self.ttl, zone_id: &f.zone_id, url: f.url.clone(), moment: f.moment };
            chunked::keep(&self.cache, object, blocks, f.len as u64)
        } else {
            let entry = cache::Entry {
                status: f.status,
                headers: f.headers.clone(),
                body: blocks.first().cloned().unwrap_or_default(),
                stored: Instant::now(),
                ttl: self.ttl,
                zone_id: f.zone_id.clone(),
                url: f.url.clone(),
                piece: None,
            };
            self.cache.put_since(self.key.clone(), entry, f.moment)
        };
        if let Some((key, names, asked)) = self.varies.filter(|_| kept == Kept::Yes) {
            vary::learned(&self.cache, &key, &names, &asked, &f.zone_id, &f.url, f.moment).await;
        }
        kept
    }
}

impl Filling {
    /// Begin with an answer of `len` bytes (its `headers` as they are stored).
    #[allow(clippy::too_many_arguments)]
    pub fn new(status: StatusCode, mut headers: HeaderMap, len: u64, chunks: bool, zone_id: &str, url: &str, moment: Moment, permit: tokio::sync::OwnedSemaphorePermit) -> Arc<Self> {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        let len = len as usize;
        let state = State { blocks: Vec::new(), tail: Vec::new(), told: 0, end: None, readers: 0, waiting: HashMap::new(), next: 0 };
        Arc::new(Filling {
            status,
            headers,
            zone_id: zone_id.to_string(),
            url: url.to_string(),
            moment,
            len,
            block: if chunks { chunked::CHUNK as usize } else { len },
            state: Mutex::new(state),
            left: tokio::sync::Notify::new(),
            _permit: permit,
        })
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// May a visitor of the zone who asks now have it, or did a purge name it since the origin was asked?
    pub fn good_for(&self, cache: &Cache, zone_id: &str) -> bool {
        self.zone_id == zone_id && cache.spares(&self.zone_id, &self.url, &self.headers, self.moment)
    }

    /// Its body from the start, for one more visitor; `None` once it broke off.
    pub fn read(self: &Arc<Self>) -> Option<Body> {
        let mut state = self.state.lock().unwrap();
        if matches!(state.end, Some(Err(_))) {
            return None;
        }
        state.readers += 1;
        state.next += 1;
        let id = state.next;
        drop(state);
        Some(Reader { of: self.clone(), id, at: 0 }.boxed())
    }

    /// The answer to a visitor who asks for the file while it comes.
    pub fn answer(self: &Arc<Self>) -> Option<Response<Body>> {
        let mut resp = Response::new(self.read()?);
        *resp.status_mut() = self.status;
        *resp.headers_mut() = self.headers.clone();
        if self.status == StatusCode::OK {
            resp.headers_mut().insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        resp.headers_mut().entry(header::AGE).or_insert(HeaderValue::from_static("0"));
        resp.headers_mut().insert("fcf-cache-status", HeaderValue::from_static("HIT"));
        Some(resp)
    }

    /// Read `body` to its end and store it. `fill`: held meanwhile, so that
    /// others who miss the file find this (see [`Cache::join_fill`]).
    pub async fn run<B>(self: Arc<Self>, mut body: B, keep: Keep, mut fill: Option<FillGuard>)
    where
        B: hyper::body::Body<Data = Bytes> + Unpin,
        B::Error: Into<BoxError>,
    {
        let mut read = 0;
        let broken = loop {
            let frame = tokio::select! {
                frame = body.frame() => frame,
                _ = self.left.notified() => {
                    let mut state = self.state.lock().unwrap();
                    // (somebody may have come since)
                    if state.readers > 0 {
                        continue;
                    }
                    state.end = Some(Err("nobody reads it any more".into()));
                    tracing::debug!(url = %self.url, "given up at {read} of {} bytes: its visitors left", self.len);
                    return;
                }
            };
            let data = match frame {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => data,
                    Err(_) => continue,
                },
                Some(Err(e)) => break Some(format!("reading origin response: {}", e.into())),
                None if read == self.len => break None,
                None => break Some("the body is shorter than announced".into()),
            };
            if data.len() > self.len - read {
                break Some("the body is longer than announced".into());
            }
            read += data.len();
            self.add(&data, read);
            // (the length is all there is: what follows, if anything, is no part of it)
            if read == self.len {
                break None;
            }
        };
        if let Some(why) = broken {
            tracing::warn!(url = %self.url, "an answer broke off at {read} of {} bytes while it was passed on: {why}", self.len);
            self.finish(Err(why));
            return;
        }
        let blocks = {
            let mut state = self.state.lock().unwrap();
            if !state.tail.is_empty() {
                let last = Bytes::from(std::mem::take(&mut state.tail));
                state.blocks.push(last);
            }
            state.blocks.clone()
        };
        let kept = keep.store(&self, &blocks).await;
        if let Some(fill) = fill.as_mut().filter(|_| kept.look_again()) {
            fill.kept();
        }
        // whoever asks from here on is answered from the cache, not from this
        drop(fill);
        self.finish(Ok(()));
    }

    /// `data` came, which makes it `read` bytes.
    fn add(&self, mut data: &[u8], read: usize) {
        let mut state = self.state.lock().unwrap();
        while !data.is_empty() {
            let have = state.blocks.len() * self.block + state.tail.len();
            if state.tail.is_empty() {
                state.tail.reserve_exact((self.len - have).min(self.block));
            }
            let (now, rest) = data.split_at((self.block - state.tail.len()).min(data.len()));
            state.tail.extend_from_slice(now);
            data = rest;
            if state.tail.len() == self.block {
                let full = Bytes::from(std::mem::take(&mut state.tail));
                state.blocks.push(full);
            }
        }
        // (the last of it is told once it is stored)
        if read < self.len {
            state.told = read;
            wake(state);
        }
    }

    fn finish(&self, end: Result<(), String>) {
        let mut state = self.state.lock().unwrap();
        if end.is_ok() {
            state.told = self.len;
        }
        state.end = Some(end);
        wake(state);
    }
}

fn wake(mut state: std::sync::MutexGuard<'_, State>) {
    let waiting = std::mem::take(&mut state.waiting);
    drop(state);
    for waker in waiting.into_values() {
        waker.wake();
    }
}

/// One visitor's way through a [`Filling`].
struct Reader {
    of: Arc<Filling>,
    id: u64,
    at: usize,
}

impl hyper::body::Body for Reader {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let (of, at) = (self.of.clone(), self.at);
        if at == of.len {
            return Poll::Ready(None);
        }
        let mut state = of.state.lock().unwrap();
        if at < state.told {
            let (n, start) = (at / of.block, at % of.block);
            let most = (state.told - at).min(PIECE);
            let piece = match state.blocks.get(n) {
                Some(block) => block.slice(start..(start + most).min(block.len())),
                None => Bytes::copy_from_slice(&state.tail[start..(start + most).min(state.tail.len())]),
            };
            drop(state);
            self.at += piece.len();
            return Poll::Ready(Some(Ok(Frame::data(piece))));
        }
        if let Some(Err(why)) = &state.end {
            return Poll::Ready(Some(Err(why.clone().into())));
        }
        state.waiting.insert(self.id, cx.waker().clone());
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.at == self.of.len
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact((self.of.len - self.at) as u64)
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        let mut state = self.of.state.lock().unwrap();
        state.waiting.remove(&self.id);
        state.readers -= 1;
        let none = state.readers == 0;
        drop(state);
        if none {
            self.of.left.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Pipe(tokio::sync::mpsc::Receiver<Result<Bytes, BoxError>>, Arc<AtomicBool>);

    impl hyper::body::Body for Pipe {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            self.0.poll_recv(cx).map(|d| d.map(|d| d.map(Frame::data)))
        }
    }
    impl Drop for Pipe {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
        }
    }

    const KEY: &str = "https|a.test/f.bin|ae=";
    type Origin = tokio::sync::mpsc::Sender<Result<Bytes, BoxError>>;

    /// A file of `len` bytes on its way into `cache`, the origin's end of it,
    /// and whether the origin's answer was let go.
    fn begin(cache: &Arc<Cache>, len: usize, chunks: bool) -> (Arc<Filling>, Origin, Arc<AtomicBool>) {
        let permit = Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned().unwrap();
        let filling = Filling::new(StatusCode::OK, HeaderMap::new(), len as u64, chunks, "z", "a.test/f.bin", cache.moment(), permit);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let over = Arc::new(AtomicBool::new(false));
        let cache::Join::Lead(guard) = cache.join_fill(KEY) else { panic!("nobody else fetches it") };
        guard.publish(filling.clone());
        let keep = Keep { cache: cache.clone(), key: KEY.into(), ttl: Duration::from_secs(60), chunks, varies: None };
        tokio::spawn(filling.clone().run(Pipe(rx, over.clone()), keep, Some(guard)));
        (filling, tx, over)
    }

    async fn some(body: &mut Body, want: usize) -> Vec<u8> {
        let mut got = Vec::new();
        while got.len() < want {
            got.extend_from_slice(&body.frame().await.unwrap().unwrap().into_data().unwrap());
        }
        got
    }

    async fn until(what: impl Fn() -> bool) {
        for _ in 0..500 {
            if what() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
        panic!("it did not come to that");
    }

    #[tokio::test]
    async fn visitors_read_at_their_own_pace_what_is_there_and_then_find_it_stored() {
        for chunks in [false, true] {
            let cache = Arc::new(Cache::new(1 << 26));
            let data: Vec<u8> = (0..chunked::CHUNK as usize * 2 + 77).map(|i| (i % 251) as u8).collect();
            let (filling, origin, _) = begin(&cache, data.len(), chunks);
            let mut first = filling.read().unwrap();
            let mut slow = filling.read().unwrap();
            assert_eq!(hyper::body::Body::size_hint(&first).exact(), Some(data.len() as u64));
            origin.send(Ok(Bytes::copy_from_slice(&data[..1000]))).await.unwrap();
            assert_eq!(some(&mut first, 1000).await, &data[..1000], "before the rest is there");
            // one who asks for it now is told of it
            let cache::Join::Wait(mut told) = cache.join_fill(KEY) else { panic!("it is on its way") };
            let joined = told.wait_for(Option::is_some).await.unwrap().clone().unwrap();
            assert!(joined.good_for(&cache, "z") && !joined.good_for(&cache, "other"));
            let mut late = joined.answer().unwrap().into_body();
            origin.send(Ok(Bytes::copy_from_slice(&data[1000..data.len() - 1]))).await.unwrap();
            assert_eq!(some(&mut first, data.len() - 1001).await, &data[1000..data.len() - 1]);
            // the last byte is held back until it is stored
            assert!(cache.get(KEY).is_none());
            origin.send(Ok(Bytes::copy_from_slice(&data[data.len() - 1..]))).await.unwrap();
            assert_eq!(some(&mut first, 1).await, &data[data.len() - 1..]);
            let entry = cache.get(KEY).expect("stored");
            assert_eq!((entry.piece.is_some(), entry.headers.get(header::CONTENT_LENGTH).unwrap().to_str().unwrap()), (chunks, data.len().to_string().as_str()));
            assert!(first.frame().await.is_none());
            for body in [&mut slow, &mut late] {
                assert!(some(body, data.len()).await == data && body.frame().await.is_none());
            }
            assert!(!matches!(cache.join_fill(KEY), cache::Join::Wait(_)));
        }
    }

    #[tokio::test]
    async fn an_answer_that_breaks_off_is_an_error_to_its_visitors_and_not_stored() {
        for (last, len) in [(None, 100), (Some(Err("reset".into())), 100), (Some(Ok(Bytes::from(vec![0; 91]))), 100)] {
            let cache = Arc::new(Cache::new(1 << 20));
            let (filling, origin, _) = begin(&cache, len, false);
            let mut body = filling.read().unwrap();
            origin.send(Ok(Bytes::from(vec![7; 10]))).await.unwrap();
            assert_eq!(some(&mut body, 10).await, [7; 10]);
            if let Some(last) = last {
                origin.send(last).await.unwrap();
            }
            drop(origin);
            assert!(body.frame().await.unwrap().is_err());
            assert!(cache.get(KEY).is_none() && filling.read().is_none(), "nobody joins it any more");
        }
    }

    #[tokio::test]
    async fn the_origin_is_not_read_on_once_everybody_left() {
        let cache = Arc::new(Cache::new(1 << 20));
        let (filling, origin, over) = begin(&cache, 100, false);
        let (one, other) = (filling.read().unwrap(), filling.read().unwrap());
        drop(one);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!over.load(Ordering::SeqCst), "somebody still reads it");
        drop(other);
        until(|| over.load(Ordering::SeqCst)).await;
        drop(origin);
        assert!(filling.read().is_none() && cache.get(KEY).is_none());
        // a purge while it comes: whoever asks after that does not get it
        let cache = Arc::new(Cache::new(1 << 20));
        let (filling, origin, _) = begin(&cache, 4, false);
        let mut body = filling.read().unwrap();
        cache.purge_urls("z", &["https://a.test/f.bin".into()], false);
        assert!(!filling.good_for(&cache, "z"));
        origin.send(Ok(Bytes::from_static(b"file"))).await.unwrap();
        assert_eq!(some(&mut body, 4).await, b"file", "who had asked before does");
        assert!(cache.get(KEY).is_none());
    }

    #[tokio::test]
    async fn an_origin_that_sends_a_byte_at_a_time_costs_no_more_memory_than_the_file() {
        let cache = Arc::new(Cache::new(1 << 20));
        let (filling, origin, _) = begin(&cache, 5000, false);
        let mut body = filling.read().unwrap();
        let sender = tokio::spawn(async move {
            for i in 0..5000 {
                origin.send(Ok(Bytes::from(vec![(i % 251) as u8]))).await.unwrap();
            }
        });
        let got = some(&mut body, 5000).await;
        sender.await.unwrap();
        assert!(got.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
        assert_eq!(filling.state.lock().unwrap().blocks.len(), 1);
    }
}
