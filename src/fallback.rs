use crate::IfEvent;
// Replace async-io imports
// use async_io::Timer;
use tokio::time::{interval_at, Interval};
use futures::stream::{FusedStream, Stream};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{HashSet, VecDeque};
use std::io::{Result, Error, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "wasi"))]
pub enum IfAddr {
    V4(Ifv4Addr),
    V6(Ifv6Addr),
}

#[cfg(any(target_os = "wasi"))]
#[derive(Debug, Clone)]
pub struct Ifv4Addr {
    pub ip: std::net::Ipv4Addr,
    pub netmask: std::net::Ipv4Addr,
}

#[cfg(any(target_os = "wasi"))]
#[derive(Debug, Clone)]
pub struct Ifv6Addr {
    pub ip: std::net::Ipv6Addr,
    pub netmask: std::net::Ipv6Addr,
}

#[cfg(any(target_os = "wasi"))]
impl IfAddr {
    pub fn ip(&self) -> std::net::IpAddr {
        match self {
            IfAddr::V4(addr) => std::net::IpAddr::V4(addr.ip),
            IfAddr::V6(addr) => std::net::IpAddr::V6(addr.ip),
        }
    }
}
pub mod tokio2 {
    //! An interface watcher.
    //! **On this platform there is no difference between `tokio` and `smol` features,**
    //! **this was done to maintain the api compatible with other platforms**.

    /// Watches for interface changes.
    pub type IfWatcher = super::IfWatcher;
}

#[cfg(feature = "smol")]
pub mod smol {
    //! An interface watcher.
    //! **On this platform there is no difference between `tokio` and `smol` features,**
    //! **this was done to maintain the api compatible with other platforms**.

    /// Watches for interface changes.
    pub type IfWatcher = super::IfWatcher;
}

/// An address set/watcher
#[derive(Debug)]
pub struct IfWatcher {
    addrs: HashSet<IpNet>,
    queue: VecDeque<IfEvent>,
    ticker: Interval,
}

impl IfWatcher {
    /// Create a watcher.
    pub fn new() -> Result<Self> {
        let mut watcher = Self {
            addrs: Default::default(),
            queue: Default::default(),
            ticker: interval_at(Instant::now().into(), Duration::from_secs(10)),
        };
        watcher.resync()?;
        Ok(watcher)
    }

    fn resync(&mut self) -> Result<()> {
        #[cfg(not(target_os = "wasi"))]
        let addrs = if_addrs::get_if_addrs()?;

        #[cfg(target_os = "wasi")]
        let addrs = get_wasix_if_addrs()?;

        for old_addr in self.addrs.clone() {
            if !addrs.iter().any(|addr| addr.ip() == old_addr.addr()) {
                self.addrs.remove(&old_addr);
                self.queue.push_back(IfEvent::Down(old_addr));
            }
        }
        for new_addr in addrs {
            // FIX: Pass new_addr directly, not new_addr.addr
            let ipnet = ifaddr_to_ipnet(new_addr);
            if self.addrs.insert(ipnet) {
                self.queue.push_back(IfEvent::Up(ipnet));
            }
        }
        Ok(())
    }

    /// Iterate over current networks.
    pub fn iter(&self) -> impl Iterator<Item = &IpNet> {
        self.addrs.iter()
    }

    /// Poll for an address change event.
    pub fn poll_if_event(&mut self, cx: &mut Context) -> Poll<Result<IfEvent>> {
        loop {
            if let Some(event) = self.queue.pop_front() {
                return Poll::Ready(Ok(event));
            }
            if self.ticker.poll_tick(cx).is_pending() {
                return Poll::Pending;
            }
            if let Err(err) = self.resync() {
                return Poll::Ready(Err(err));
            }
        }
    }
}
#[cfg(target_os = "wasi")]
fn get_wasix_if_addrs() -> Result<Vec<IfAddr>> {
    use wasix::{port_addr_list, AddrCidr, ADDRESS_FAMILY_INET4, ADDRESS_FAMILY_INET6};

    let mut naddrs = 0;
    unsafe {
        port_addr_list(std::ptr::null_mut(), &mut naddrs).map_err(|e| Error::new(ErrorKind::Other, e.message()))?;
    }

    let mut addrs = vec![unsafe { std::mem::zeroed::<AddrCidr>() }; naddrs];
    unsafe {
        port_addr_list(addrs.as_mut_ptr(), &mut naddrs).map_err(|e| Error::new(ErrorKind::Other, e.message()))?;
    }

    let mut res = Vec::new();
    for a in addrs {
        match a.tag {
            t if t == ADDRESS_FAMILY_INET4.raw() => {
                let inet4 = unsafe { a.u.inet4 };
                let ip = std::net::Ipv4Addr::new(inet4.addr.n0, inet4.addr.n1, inet4.addr.h0, inet4.addr.h1);
                let netmask = std::net::Ipv4Addr::from(u32::MAX.wrapping_shl(32 - inet4.prefix as u32));
                res.push(IfAddr::V4(Ifv4Addr { ip, netmask }));
            }
            t if t == ADDRESS_FAMILY_INET6.raw() => {
                let inet6 = unsafe { a.u.inet6 };
                let ip = std::net::Ipv6Addr::new(inet6.addr.n0, inet6.addr.n1, inet6.addr.n2, inet6.addr.n3, inet6.addr.h0, inet6.addr.h1, inet6.addr.h2, inet6.addr.h3);
                let netmask = std::net::Ipv6Addr::from(u128::MAX.wrapping_shl(128 - inet6.prefix as u32));
                res.push(IfAddr::V6(Ifv6Addr { ip, netmask }));
            }
            _ => {}
        }
    }
    Ok(res)
}
impl Stream for IfWatcher {
    type Item = Result<IfEvent>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::into_inner(self).poll_if_event(cx).map(Some)
    }
}

impl FusedStream for IfWatcher {
    fn is_terminated(&self) -> bool {
        false
    }
}

fn ifaddr_to_ipnet(addr: IfAddr) -> IpNet {
    match addr {
        IfAddr::V4(ip) => {
            let prefix_len = (!u32::from_be_bytes(ip.netmask.octets())).leading_zeros();
            IpNet::V4(
                Ipv4Net::new(ip.ip, prefix_len as u8).unwrap(),
            )
        }
        IfAddr::V6(ip) => {
            let prefix_len = (!u128::from_be_bytes(ip.netmask.octets())).leading_zeros();
            IpNet::V6(
                Ipv6Net::new(ip.ip, prefix_len as u8).unwrap(),
            )
        }
    }
}
