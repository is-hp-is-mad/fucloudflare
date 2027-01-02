//! Provinces of mainland China's IPv6 addresses from the "ZX IP地址数据库"
//! (<https://ip.zxinc.org/>), for the nodes whose operator agreed to its terms.
//!
//! ip2region and GeoLite2 put most of China Telecom's and Unicom's IPv6
//! space in Beijing or nowhere, so that a steering rule by province missed
//! those visitors. ZX knows them, but its licence allows non-commercial use
//! only: nothing of it is part of fucf, and nothing is downloaded before
//! `--geoip-zx-accept-license true`. Then the node fetches the archive from
//! its publisher, keeps the database and the licence next to each other in
//! `<data-dir>/geoip-zx`, and looks for a newer one every week.
//!
//! The file (`ipv6wry.db`, "IPDB" format, little endian): `IPDB`, version
//! (2 bytes), length of an offset (u8) and of an address (u8), number of
//! records (u64), offset of the index (u64); the index has the first address
//! of each range (its upper 64 bits) and the offset of its record: two
//! texts ended by NUL, where the byte 2 and an offset stand for a text
//! elsewhere. The first text is `国家\t省\t市\t…`.

use std::io::{Cursor, Read};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const URL: &str = "https://ip.zxinc.org/ip.7z";
const DB: &str = "ipv6wry.db";
const LICENSE: &str = "版权声明.txt";
const MAX_ARCHIVE: usize = 16 << 20;
const MAX_FILE: u64 = 64 << 20;
const WEEK: Duration = Duration::from_secs(7 * 86400);
/// Fewer ranges than this is not the real database.
const PLAUSIBLE: usize = 10_000;

/// Where each range starts (upper 64 bits of the address), in order, and its province.
#[derive(Debug, Default)]
pub struct Provinces(Vec<(u64, Option<&'static str>)>);

impl Provinces {
    /// Read `ipv6wry.db`: the provinces, and how many records there were.
    pub fn parse(d: &[u8]) -> Result<(Provinces, usize), String> {
        let number = |at: usize, len: usize| -> Option<u64> {
            let b = d.get(at..at.checked_add(len)?)?;
            Some(b.iter().rev().fold(0u64, |n, b| n << 8 | u64::from(*b)))
        };
        if d.get(..4) != Some(b"IPDB") || d.len() < 24 || d[5] != 0 {
            return Err("not an IPDB file of a version this build reads".into());
        }
        let (offset_len, addr_len) = (d[6] as usize, d[7] as usize);
        if !(2..=8).contains(&offset_len) || addr_len != 8 {
            return Err(format!("offsets of {offset_len} and addresses of {addr_len} bytes: not the IPv6 database"));
        }
        let short = || "the file is cut short".to_string();
        let records = usize::try_from(number(8, 8).ok_or_else(short)?).map_err(|_| short())?;
        let index = usize::try_from(number(16, 8).ok_or_else(short)?).map_err(|_| short())?;
        let entry = offset_len + addr_len;
        if records.checked_mul(entry).and_then(|n| n.checked_add(index)).is_none_or(|end| end > d.len()) {
            return Err(short());
        }
        let mut out: Vec<(u64, Option<&'static str>)> = Vec::new();
        let mut last = None;
        for i in 0..records {
            let at = index + i * entry;
            let start = number(at, addr_len).ok_or_else(short)?;
            if last.is_some_and(|l| l >= start) {
                return Err("the index is not in order".into());
            }
            last = Some(start);
            let mut text = number(at + addr_len, offset_len).ok_or_else(short)? as usize;
            // a redirect leads to a text; a longer chain is a broken file
            for _ in 0..4 {
                if d.get(text) != Some(&2) {
                    break;
                }
                text = number(text + 1, offset_len).ok_or_else(short)? as usize;
            }
            let rest = d.get(text..).ok_or_else(short)?;
            let end = memchr::memchr(0, rest).ok_or_else(short)?;
            let province = std::str::from_utf8(&rest[..end]).ok().and_then(province);
            if out.last().is_none_or(|(_, p)| *p != province) {
                out.push((start, province));
            }
        }
        Ok((Provinces(out), records))
    }

    /// ISO 3166-2:CN code of the province `ip` is in, if the database knows it.
    pub fn lookup(&self, ip: Ipv6Addr) -> Option<&'static str> {
        let key = (u128::from(ip) >> 64) as u64;
        let after = self.0.partition_point(|(start, _)| *start <= key);
        self.0[..after].last()?.1
    }
}

fn province(text: &str) -> Option<&'static str> {
    let mut f = text.split('\t');
    if f.next() != Some("中国") {
        return None;
    }
    // `江苏省`, `上海市`, and the autonomous regions as `广西区`
    crate::geo_cn::province_code(f.next()?.trim_end_matches('区'))
}

/// The database and its licence out of the publisher's archive.
fn unpack(archive: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut seven = sevenz_rust2::ArchiveReader::new_with_memory_limit(Cursor::new(archive), sevenz_rust2::Password::empty(), (MAX_FILE >> 10) as usize)
        .map_err(|e| format!("not a 7z archive: {e}"))?;
    let (mut db, mut license) = (None, None);
    seven
        .for_each_entries(|entry, reader| {
            let want = match entry.name().rsplit(['/', '\\']).next() {
                Some(DB) => &mut db,
                Some(LICENSE) => &mut license,
                _ => {
                    // the entries of a block follow each other: read past this one
                    std::io::copy(&mut reader.take(MAX_FILE), &mut std::io::sink())?;
                    return Ok(true);
                }
            };
            let mut data = Vec::new();
            reader.take(MAX_FILE).read_to_end(&mut data)?;
            *want = Some(data);
            Ok(true)
        })
        .map_err(|e| format!("cannot unpack the archive: {e}"))?;
    match (db, license) {
        (Some(db), Some(license)) => Ok((db, license)),
        (None, _) => Err(format!("no {DB} in the archive")),
        // its terms: no copy without them
        (_, None) => Err(format!("no {LICENSE} in the archive")),
    }
}

fn plausible(db: &[u8]) -> Result<(Provinces, usize), String> {
    let (provinces, records) = Provinces::parse(db)?;
    if records < PLAUSIBLE {
        return Err(format!("only {records} records"));
    }
    Ok((provinces, records))
}

fn save(dir: &Path, db: &[u8], license: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (name, data) in [(LICENSE, license), (DB, db)] {
        let tmp = dir.join(format!("{name}.tmp"));
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, dir.join(name))?;
    }
    Ok(())
}

/// Load the copy on disk, then keep it up to date. Only for a node whose
/// operator agreed to the licence.
pub async fn run(geo: Arc<crate::geo::Geo>, edge: Arc<crate::edge::Edge>, dir: PathBuf) {
    tracing::info!("ZX IP地址数据库 (https://ip.zxinc.org/) is in use, for non-commercial purposes only: its licence is kept in {}", dir.display());
    let path = dir.join(DB);
    let kept = tokio::task::spawn_blocking(move || {
        let age = std::fs::metadata(&path).ok()?.modified().ok()?.elapsed().unwrap_or_default();
        let read = std::fs::read(&path).map_err(|e| e.to_string()).and_then(|d| plausible(&d));
        Some((age, read))
    })
    .await
    .ok()
    .flatten();
    let mut wait = Duration::ZERO;
    match kept {
        Some((age, Ok((provinces, records)))) => {
            tracing::info!("ZX IPv6 database: {records} records");
            geo.set_zx(provinces);
            wait = WEEK.saturating_sub(age);
        }
        Some((_, Err(e))) => tracing::warn!("ZX IPv6 database in {}: {e}; it is downloaded again", dir.display()),
        None => {}
    }
    loop {
        tokio::time::sleep(wait).await;
        wait = match update(&geo, &edge, &dir).await {
            Ok(records) => {
                tracing::info!("ZX IPv6 database: {records} records, from {URL}");
                WEEK
            }
            Err(e) => {
                tracing::warn!("ZX IPv6 database: {e}; tried again in an hour");
                Duration::from_secs(3600)
            }
        };
    }
}

async fn update(geo: &crate::geo::Geo, edge: &crate::edge::Edge, dir: &Path) -> Result<usize, String> {
    let archive = crate::edge::reputation::fetch_bytes(edge, URL, MAX_ARCHIVE).await.map_err(|e| format!("{URL}: {e}"))?;
    let dir = dir.to_path_buf();
    let (provinces, records) = tokio::task::spawn_blocking(move || {
        let (db, license) = unpack(&archive)?;
        let read = plausible(&db)?;
        if let Err(e) = save(&dir, &db, &license) {
            tracing::warn!("ZX IPv6 database: cannot keep it in {}: {e}", dir.display());
        }
        Ok::<_, String>(read)
    })
    .await
    .map_err(|e| e.to_string())??;
    geo.set_zx(provinces);
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    /// Four made-up ranges in the real format, packed the way the publisher does.
    const ARCHIVE: &str = "N3q8ryccAANfoobTBQEAAAAAAAAjAAAAAAAAAFkaQvsANBlJ7o3/vBBlUD9wy2GC+RjuIt26oeCD2gJqfQaqd93Be2OLGe+V9F2renX57Y6PcvckNhImbh00T2ZHkpmGHQgpnLdjEuh2SCtome6GU1E4HW5cuzE7AuxLJCxpWI3+WlRJjxNs+iipBinR8mUob7eWAw2M9C6BPggRwBdYnf/0mYAAAACBMweuD9Uvw85WbCkfSCtBMmjGwEzTRxY9yMwR07osPZ0Spjx3klF+qslVHz3pdAKcO0OWxKBoiZfL/6mr9bo4goPHbsRpRZ6AqjDOcR24Rz0xjvllxvmmGE++cR6wvOoTtokwW3MQoZv9eoAoHDjVH0WrLSAWhMg///R54AAXBoCFAQmAgAAHCwEAASMDAQEFXQAAgAAMgJoKAaAK51IAAA==";

    fn unpacked() -> (Vec<u8>, Vec<u8>) {
        unpack(&base64::engine::general_purpose::STANDARD.decode(ARCHIVE).unwrap()).unwrap()
    }

    #[test]
    fn reads_the_archive_and_finds_provinces() {
        let (db, license) = unpacked();
        assert_eq!(license, "非商业许可".as_bytes());
        let (p, records) = Provinces::parse(&db).unwrap();
        assert_eq!(records, 4);
        let at = |ip: &str| p.lookup(ip.parse().unwrap());
        assert_eq!(at("2001:db8::1"), None, "before the first range");
        assert_eq!(at("2001:db8:1::"), Some("JS"));
        assert_eq!(at("2001:db8:1:ffff:ffff::1"), Some("JS"));
        assert_eq!(at("2001:db8:2::1"), Some("NM"));
        assert_eq!(at("2001:db8:3::1"), None, "not in China");
        assert_eq!(at("2001:db8:4::1"), Some("JS"), "a record that redirects to another's text");
        assert!(plausible(&db).is_err(), "a handful of records is not the real database");
    }

    #[test]
    fn refuses_what_is_not_the_database() {
        let (db, _) = unpacked();
        for cut in 0..db.len() {
            assert!(Provinces::parse(&db[..cut]).is_err(), "cut at {cut}");
        }
        assert!(Provinces::parse(b"<html>not found</html> and some more text").is_err());
        assert!(unpack(b"<html>not found</html>").is_err());
        let mut v4 = db.clone();
        v4[7] = 4;
        assert!(Provinces::parse(&v4).is_err());
        let mut huge = db;
        huge[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(Provinces::parse(&huge).is_err());
    }

    #[test]
    fn goes_before_the_other_databases_for_ipv6() {
        let geo = crate::geo::Geo::default();
        let ip = "2001:db8:1::1".parse().unwrap();
        assert!(!geo.has_zx() && geo.locate(ip).region.is_none());
        geo.set_zx(Provinces::parse(&unpacked().0).unwrap().0);
        let loc = geo.locate(ip);
        assert_eq!((loc.country.as_deref(), loc.continent.as_deref(), loc.region.as_deref()), (Some("CN"), Some("AS"), Some("JS")));
        assert!(geo.has_zx() && !geo.has_cn_db());
        assert_eq!(geo.locate("2001:db8:3::1".parse().unwrap()), Default::default());
        assert_eq!(geo.locate("192.0.2.1".parse().unwrap()), Default::default());
    }
}
