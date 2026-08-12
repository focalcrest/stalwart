/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#![warn(clippy::large_futures)]

use crate::auth::{AccessTokenInner, EmailAddress};
use crate::manager::application::WebApplications;
use crate::network::asn::AsnGeoLookupData;
use crate::{
    auth::{AccountCache, DomainCache, EmailCache, MailingListCache, RoleCache, TenantCache},
    config::{
        mailstore::{
            email::EmailConfig,
            imap::ImapConfig,
            scripts::Scripting,
            spamfilter::{IpResolver, SpamClassifier, SpamFilterConfig},
        },
        smtp::auth::DkimSigners,
    },
    ipc::TrainTaskController,
    network::security::BlockedIps,
};
use ahash::{AHashMap, AHashSet};
use arc_swap::ArcSwap;
use auth::oauth::config::OAuthConfig;
use calcard::common::timezone::Tz;
use config::{
    groupware::GroupwareConfig,
    mailstore::jmap::JmapConfig,
    network::Network,
    smtp::{
        SmtpConfig,
        resolver::{Policy, Tlsa},
    },
    storage::Storage,
    telemetry::Metrics,
};
use ipc::{BroadcastEvent, PushEvent, QueueEvent, ReportingEvent};
use mail_auth::{MX, RecordSet, Txt};
use manager::application::Resource;
use parking_lot::{Mutex, RwLock};
use rustls::sign::CertifiedKey;
use std::sync::atomic::AtomicU64;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use store::InMemoryStore;
use tinyvec::TinyVec;
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio_rustls::TlsConnector;
use types::{acl::AclGrant, special_use::SpecialUse};
use utils::{
    cache::{Cache, CacheWithTtl},
    snowflake::SnowflakeIdGenerator,
};

pub mod auth;
pub mod cache;
pub mod config;
pub mod expr;
pub mod i18n;
pub mod ipc;
pub mod manager;
pub mod network;
pub mod scripts;
pub mod sharing;
pub mod storage;
pub mod telemetry;

// SPDX-SnippetBegin
// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: LicenseRef-SEL

#[cfg(feature = "enterprise")]
pub mod enterprise;

// SPDX-SnippetEnd

pub use psl;

pub static VERSION_PRIVATE: &str = env!("CARGO_PKG_VERSION");
pub static VERSION_PUBLIC: &str = "1.0.0";

pub static USER_AGENT: &str = "Stalwart/1.0.0";
pub static DAEMON_NAME: &str = concat!("Stalwart v", env!("CARGO_PKG_VERSION"),);
pub static PROD_ID: &str = "-//Stalwart Labs LLC//Stalwart Server//EN";

/*

Schema history:

1 - v0.12.0
2 - v0.12.4
3 - v0.13.0
4 - v0.14.0
5 - v0.15.0
6 - v0.16.0

*/

pub const DATABASE_SCHEMA_VERSION: u32 = 6;

pub const LONG_1D_SLUMBER: Duration = Duration::from_secs(60 * 60 * 24);
pub const LONG_1Y_SLUMBER: Duration = Duration::from_secs(60 * 60 * 24 * 365);

pub const IPC_CHANNEL_BUFFER: usize = 1024;

pub const KV_ACME: u8 = 0;
pub const KV_OAUTH: u8 = 1;
pub const KV_RATE_LIMIT_RCPT: u8 = 2;
pub const KV_RATE_LIMIT_SCAN: u8 = 3;
pub const KV_RATE_LIMIT_LOITER: u8 = 4;
pub const KV_RATE_LIMIT_AUTH: u8 = 5;
pub const KV_RATE_LIMIT_SMTP: u8 = 6;
pub const KV_RATE_LIMIT_CONTACT: u8 = 7;
pub const KV_RATE_LIMIT_HTTP_AUTHENTICATED: u8 = 8;
pub const KV_RATE_LIMIT_HTTP_ANONYMOUS: u8 = 9;
pub const KV_RATE_LIMIT_IMAP: u8 = 10;
pub const KV_QUOTA_BLOB: u8 = 11;
pub const KV_GREYLIST: u8 = 16;
pub const KV_LOCK_QUEUE_MESSAGE: u8 = 21;
pub const KV_LOCK_TASK: u8 = 23;
pub const KV_LOCK_DAV: u8 = 25;
pub const KV_SIEVE_ID: u8 = 26;

#[derive(Clone)]
pub struct Server {
    pub inner: Arc<Inner>,
    pub core: Arc<Core>,
}

pub struct Inner {
    pub shared_core: ArcSwap<Core>,
    pub data: Data,
    pub cache: Caches,
    pub ipc: Ipc,
}

#[allow(clippy::type_complexity)]
pub struct Data {
    pub spam_classifier: ArcSwap<SpamClassifier>,

    pub tls_certificates: ArcSwap<AHashMap<Box<str>, Arc<CertifiedKey>>>,
    pub tls_self_signed_cert: Option<Arc<CertifiedKey>>,

    pub blocked_ips: RwLock<BlockedIps>,
    pub lookup_stores: ArcSwap<AHashMap<Box<str>, InMemoryStore>>,

    pub asn_geo_data: AsnGeoLookupData,

    pub jmap_id_gen: SnowflakeIdGenerator,
    pub queue_id_gen: SnowflakeIdGenerator,
    pub span_id_gen: SnowflakeIdGenerator,
    pub registry_id_gen: SnowflakeIdGenerator,
    pub queue_status: AtomicBool,

    pub applications: WebApplications,
    pub logos: Mutex<AHashMap<Box<str>, LogoCache>>,

    pub smtp_connectors: TlsConnectors,
}

#[derive(Clone)]
pub struct LogoCache {
    domain_id: u32,
    tenant_id: Option<u32>,
    data: Option<Resource<Vec<u8>>>,
}

pub struct Caches {
    pub access_tokens: Cache<u32, Arc<AccessTokenInner>>,
    pub http_auth: Cache<Box<str>, HttpAuthCache>,

    pub messages: Cache<u32, Arc<MessageStoreCache>>,
    pub files: Cache<u32, Arc<DavResources>>,
    pub contacts: Cache<u32, Arc<DavResources>>,
    pub events: Cache<u32, Arc<DavResources>>,
    pub scheduling: Cache<u32, Arc<DavResources>>,

    pub emails: Cache<EmailAddress, EmailCache>,
    pub emails_negative: CacheWithTtl<EmailAddress, ()>,
    pub domain_names: Cache<Box<str>, u32>,
    pub domain_names_negative: CacheWithTtl<Box<str>, ()>,

    pub domains: Cache<u32, Arc<DomainCache>>,
    pub accounts: Cache<u32, Arc<AccountCache>>,
    pub roles: Cache<u32, Arc<RoleCache>>,
    pub tenants: Cache<u32, Arc<TenantCache>>,
    pub lists: Cache<u32, Arc<MailingListCache>>,

    pub dkim_signers: Cache<u32, Arc<DkimSigners>>,

    pub dns_txt: CacheWithTtl<Box<str>, Txt>,
    pub dns_mx: CacheWithTtl<Box<str>, RecordSet<MX>>,
    pub dns_ptr: CacheWithTtl<IpAddr, RecordSet<Box<str>>>,
    pub dns_ipv4: CacheWithTtl<Box<str>, RecordSet<Ipv4Addr>>,
    pub dns_ipv6: CacheWithTtl<Box<str>, RecordSet<Ipv6Addr>>,
    pub dns_tlsa: CacheWithTtl<Box<str>, Arc<Tlsa>>,
    pub dns_mta_sts: CacheWithTtl<Box<str>, Arc<Policy>>,
    pub dns_rbl: CacheWithTtl<Box<str>, Option<Arc<IpResolver>>>,

    pub negative_cache_ttl: Duration,
}

#[derive(Debug, Clone)]
pub struct MessageStoreCache {
    pub emails: Arc<MessagesCache>,
    pub mailboxes: Arc<MailboxesCache>,
    pub update_lock: Arc<UpdateLock>,
    pub last_change_id: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct MailboxesCache {
    pub change_id: u64,
    pub index: AHashMap<u32, u32>,
    pub items: Box<[MailboxCache]>,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct MessagesCache {
    pub change_id: u64,
    pub items: Box<[MessageCache]>,
    pub index: AHashMap<u32, u32>,
    pub keywords: Box<[Box<str>]>,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct MessageCache {
    pub document_id: u32,
    pub mailboxes: TinyVec<[MessageUidCache; 2]>,
    pub keywords: u128,
    pub thread_id: u32,
    pub change_id: u64,
    pub size: u32,
    // Seconds since epoch, clamped below u32::MAX because that value doubles as
    // the "missing" sentinel in SearchComparator::SortedSet.
    pub received_at: u32,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MessageUidCache {
    pub mailbox_id: u32,
    pub uid: u32,
}

#[derive(Debug, Clone)]
pub struct MailboxCache {
    pub document_id: u32,
    pub name: String,
    pub path: String,
    pub role: SpecialUse,
    pub parent_id: u32,
    pub sort_order: u32,
    pub subscribers: TinyVec<[u32; 4]>,
    pub uid_validity: u32,
    pub acls: TinyVec<[AclGrant; 2]>,
}

#[derive(Debug, Clone)]
pub struct HttpAuthCache {
    pub account_id: u32,
    pub revision: u64,
    pub credential_id: Option<u32>,
    pub expires: Instant,
}

pub struct Ipc {
    pub push_tx: mpsc::Sender<PushEvent>,
    pub task_tx: Arc<Notify>,
    pub queue_tx: mpsc::Sender<QueueEvent>,
    pub report_tx: mpsc::Sender<ReportingEvent>,
    pub broadcast_tx: Option<mpsc::Sender<BroadcastEvent>>,
    pub train_task_controller: Arc<TrainTaskController>,
}

pub struct TlsConnectors {
    pub pki_verify: TlsConnector,
    pub dummy_verify: TlsConnector,
}

pub struct NameWrapper(pub String);

#[derive(Debug, Clone)]
pub struct DavResources {
    pub base_path: String,
    pub paths: AHashSet<DavPath>,
    pub resources: Vec<DavResource>,
    pub item_change_id: u64,
    pub container_change_id: u64,
    pub highest_change_id: u64,
    pub size: u64,
    pub update_lock: Arc<UpdateLock>,
}

#[derive(Debug)]
pub struct UpdateLock {
    pub semaphore: Semaphore,
    pub revision: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct DavPath {
    pub path: String,
    pub parent_id: Option<u32>,
    pub hierarchy_seq: u32,
    pub resource_idx: usize,
}

#[derive(Debug, Clone)]
pub struct DavResource {
    pub document_id: u32,
    pub data: DavResourceMetadata,
}

#[derive(Debug, Clone, Copy)]
pub struct DavResourcePath<'x> {
    pub path: &'x DavPath,
    pub resource: &'x DavResource,
}

#[derive(Debug, Clone)]
pub enum DavResourceMetadata {
    File {
        name: String,
        size: Option<u32>,
        parent_id: Option<u32>,
        acls: TinyVec<[AclGrant; 2]>,
    },
    Calendar {
        name: String,
        acls: TinyVec<[AclGrant; 2]>,
        preferences: TinyVec<[TinyCalendarPreferences; 2]>,
    },
    CalendarEvent {
        names: TinyVec<[DavName; 2]>,
        start: i64,
        duration: u32,
    },
    CalendarEventNotification {
        names: TinyVec<[DavName; 2]>,
    },
    AddressBook {
        name: String,
        acls: TinyVec<[AclGrant; 2]>,
    },
    ContactCard {
        names: TinyVec<[DavName; 2]>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct TinyCalendarPreferences {
    pub account_id: u32,
    pub tz: Tz,
    pub flags: u16,
}

#[derive(
    rkyv::Archive, rkyv::Deserialize, rkyv::Serialize, Debug, Default, Clone, PartialEq, Eq,
)]
#[rkyv(derive(Debug))]
pub struct DavName {
    pub name: String,
    pub parent_id: u32,
}

#[derive(Clone)]
pub struct Core {
    pub storage: Storage,
    pub sieve: Scripting,
    pub network: Network,
    pub oauth: OAuthConfig,
    pub email: EmailConfig,
    pub jmap: JmapConfig,
    pub imap: ImapConfig,
    pub smtp: SmtpConfig,
    pub spam: SpamFilterConfig,
    pub groupware: GroupwareConfig,
    pub metrics: Metrics,

    // SPDX-SnippetBegin
    // SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
    // SPDX-License-Identifier: LicenseRef-SEL
    #[cfg(feature = "enterprise")]
    pub enterprise: Option<enterprise::Enterprise>,
    // SPDX-SnippetEnd
}

pub trait BuildServer {
    fn build_server(&self) -> Server;
}

impl BuildServer for Arc<Inner> {
    fn build_server(&self) -> Server {
        Server {
            inner: self.clone(),
            core: self.shared_core.load_full(),
        }
    }
}

pub trait IntoString: Sized {
    fn into_string(self) -> String;
}

impl IntoString for Vec<u8> {
    fn into_string(self) -> String {
        String::from_utf8(self)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
    }
}

#[derive(Debug, Clone, Eq)]
pub struct ThrottleKey {
    pub hash: [u8; 32],
}

#[derive(Default)]
pub struct ThrottleKeyHasher {
    hash: u64,
}

#[derive(Clone, Default)]
pub struct ThrottleKeyHasherBuilder {}

pub const DEFAULT_LOGO_BASE64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAZAAAAGQCAYAAACAvzbMAAAAIGNIUk0AAHomAACAhAAA+gAAAIDo
AAB1MAAA6mAAADqYAAAXcJy6UTwAAAAGYktHRAAAAAAAAPlDu38AAAAJcEhZcwAAAlgAAAJYAJvG
vrMAAAAHdElNRQfqCAoGLQbpArqJAAA60klEQVR42u3deZxfVX3/8dd3ZjLZ90AghETCIpsguygg
FhVFxSpSta51abUt1baPtr/+fnaxtmprrVq11rpU69q60IqKokJFEBERUESWACEQyEYWsk1mO78/
3uebuYzZJvOde8699/18PO5jkiHM98y9597PPdvngJmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZ
mZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZ
mZmZmZmZmZmZ2f5qpS6AWRmCvhTre6twdI3xR40+aO36CLPmcACxStpDQOgqfO0ufC0Gip549AKT
gSnANGDSr/743f59J7AD6It/HgAGgSFgmJGg0v578QijflbwDWhV5vpr2dpNkGj/fXRAmAbMAuYD
C4HDgSOAJwJHAXNGftyun9fazbG/xfqVFkjh605gNbAcuBd4AHgYWAtsBLaiANQOMOzmZ4GDi1WA
66hlqxBAulCAOAQFhJOAM4Fl8Z91x6MHtSTarYup8c9j6aLqhEFGWig7gf74vdEtlZUo0Nwfj/uA
VcBjKIC4W8yy5gBiWSgEi+nAYhQcngScBsxlpLtpBmpRzI1/r7J+1CLZVvi6Ix6rgRuB21FwWYuC
kW9ay4bropWuECxawEGoq+ls4FjU0piFAsRCYBHltyBy0A88BKxBXV/b0HjL/cAtwD3Ag8BG38SW
iuueTbhCwJgMHAYcB5wOzAbmoRbHCShg2N5tREHkIWBdPJYDP0VjLluBYd/YVgbXM5sQMWh0AwtQ
wDgeBYh2sDiVx898sgMzhILJT1Cr5FE0lnIXGmPZAr7RbWK4XllHFFoZU9Bg9xNR99MRwPlo0Ls3
dTkbYjlwA/Bz4BE0fnIv6g7bhmd4WYe4HtkBK7QypqOgsQi1MM4CLgEOTV1GAzSN+ArgJtQ6WYmC
yXbc3WXj4LpjYzKqpTEXjWmcBLwAuAh3S+VuAPgKCih3otlem9C0YwcTGxPXF9urUYv5etDairnA
ycCrgBehdQ3tld+Wv/ZalBYKJJ8DbkXjJztQkAm4q8v2wfXDdmvUVNt24DgBeCXwbDQg3ovHNaqu
n5H0LD8GPo66ujaiQDIU/52Dif0K1wnbpbDsuRX/Ogk4Engh8FIUNGah1CFubdRPH7A5HrcBnwau
Qyvj2xxIbBfXBXucGESmA08FXoem4C5EC/66U5fPShFQi+Rh1BL5PHA5WrjocRLbxXXBgF2B4yA0
GP7rKCHhE1HXlTXbCjRz60fA14CbgT4/PMx1oOFi4DgKdVOdhfJPHZu6XJal9cAdwM+AHwLfBdY7
6WNzOYA0TOFO70EzqZ4BnAKch9ZwmO1LP1r1fm38eiVavDjoB0qz+Ho3SAwek1EL4zy0QvyZaGDc
7EBsBb6EcnH9AKVQcfdWQ/g6N0AhcCxBWW+fC7wYT8G1zhkGvgx8C42V3I8DSe35+tZYDBy9aBbV
k1F6kdekLpfV3pfQzK1bUS6unX7Q1JOvaw3FwNGDuqaOBS4DXhb/k6+5TbR2Pfsm8I9oU6xNaEdG
ryOpEV/Lmhi1cnwKmln1h8DzUeoRr+Gwsg2hRYg/AN6JZnC194N3IKkBX8OKG7V6vBt1V70VTctd
gsY+zFLqR9l/r0MtkjuI2/PiQFJpvnY1EIPINJQN98+Ao4GZON2I5SOg9PGrgO8BH0Iztob8EKou
X7sKi4FjEhog/yO0nuMo3F1leduEZml9DPgqsMYPomrydauoGDwWo3TqLwXOwNNyrVqWowzAXwCu
Avr9QKoWX6+KiYFjBnAhcClwGmp12PgENLg7MOoYRIF5OsoL5m7BzhoCbkFTf68AfumHUnX4WlVI
DB5PAp4FvAI4NXWZMrYNWAdsQOnJt8bv7UCDuu1NlYbjv2/viTGwm2MyCtoz45/bQaSrcHSjqdPt
YxIjm28diiY3TEt9UjL2CHANaolcgbIAe4A9c74+mStMz52K8la9EgWQ+anLlokhNMPnLhQg+lFQ
WAXcG7+uQ7vtbQK2oH0vxr0moXBtuhgJGr0oyExGAWcRaiEegwJJD5pmPQ2t05kHHIyzHrc9Arwf
DbT/DBjwQypfvjYZiw+o9tTc89Fc+qWpy5WRfrSv93+hLpC1aN1BdntWFIJNDzAHXdMlKLCczMiU
6/buj7NpbmDpA64G/h24Hr0AOFFjhnxNMlRY29ELLAN+E/gD9FAx6UcDsB9EwQMq2uVRCC6TUavk
MOB04DloT5ZpKJDMil+r+GseiCHgXWiQfTkeZM+Or0dm4sOkCw3angn8NZph5QWBI4ZQCvF3Azeg
0xagmhW6EEDa2t1i3ai7azEa73oBCiyzCv9tckV/7f3Vvtb/jFojO6joi0Id+TpkYtSK8oOBlwN/
g944e1KXLzOfAv4e7UVRy4Voo4JKFyPjK1NQ/TgRpeK/CLVMuxkZyK+bAdQ1+U/Av+IB9mz4GmRg
1HZupwO/h7aVnZO6bBl6L3obXUVNg8eejBq0n4xaqbNQPTkKuACtC1qQuqwTZBvqrnwvStDYosIt
zzrwec9AYUX564DfAY7EmzyNthp4D/BFNFOn8W+ghRePLtRSnYdmeh2DWiYXoNZKnWwFbgQ+iepC
wHUhGZ/3xOJDYC5KgPhbwOGpy5SZgNJe/B1wOeq+cMXdg1ifpqN6dAQKJs9AA/J1GUfbCaxE60b+
Cs2+y27mXRP4nCdS6I44AngzWhh4aOpyZWYIBY93opxJm11h90+hdTIDzeR6MpoCfgYKKHUIJlvQ
S8W/oi11vXFVyXy+Eyhs+PRk1G31G3hh4GhDaCHge9HudltdWQ9MYWbfTOAk4OloZtdJaDB+Zuoy
jsNO4DvA59BsLb9klMjnumTxZp4CnAO8AXgeeku0EUPA3Sjl9yfwm2XHFFq+84Cz0ALVU4ATqG4L
eBgNqn8MLSpd6/pitRJGjtkBfiPAdQH6AwQfjzsGA/wiwGUBusN4T7ztUayPrQAnBnh7gB8GWJlB
HTjQY12AvwmwbNfCILOqK9yoCwO8KcDaAMMZ3HC5HUMxePx+4ZzZBCuc66UB/iTAbQEejNcjdZ04
kOMjAY7xC4hVXrw5uwMsDvBXGdxcOR93BXhzO3D4LbIchQDSinX14ACvD/DL+LIzkEHdGOvxxQAn
BZjkOmSVFG/MrgDHBvhwcKtjb8ejAf4sQI8DRxqFQNIVoDfAggAvDnBrgG0VDCRXBTgnBhEPi1g1
FG5EAjwtwFcC7Mzghsr5+Lug8SEHj8QK9bcVYEqAQwJcGB/Iw6E6XVuDAX4U4JL4YtL+nczyVQge
Lw9wbYAdGdxMOR/vCbDEwSNP8bpMidfoOUHdQ6nrzP4eAwFuD/DW+Ds4gFieCm9uUwK8LVZctzz2
fvxrgOMcPPIXr9HkoAHq3wnwvQzqz/62RO4L8L4Ac1zXLDth5Jga4O8DPBQ85rG3Yyioa++04Nky
lRLr+Yyg7tl3BHikAnV9OGia7/uCJgmY5aNwU70taEA49Q2T8zEQtA7m/KDWmlVMrO9d8WH82gCf
DrA5g7q1ryCyMcA/BM2KNEsv3kxzArwlvuWkvlFyPoYC3B/g0gDTfRNXW6z73UEzDd8R4PoAj2VQ
z/Z2bA7wrqB1L2bpxBtoboA3Blgd8m/Kpz42Bq16nuGbtx7iPdCe4XRBgI8GWJFBXdvbscVBxJKK
N86sAK8JWrmb+qbI/egLcGWA+cGzYWqpcE/8boAfxJeq1PVuT8fWoPFKd2dZueKNMi3AqwLcm8HN
kPsxHJRr6ZTgQfNaCyPHkgB/HfIeZN8aNLB+SLvcZhOmcHNMCvDKoHQPqW+CKhz3BHhD0MCrWx81
VrhHWvEl6+KgNDXbMqiHuzu2BPiXMNIydv20zht1Y7wyKOlc6spfhWMwwGdDXMiV+jpaOQr3Sm/Q
Wp+PhHxnam0O8MmgyTAOItY54VePVwS4KeTbLM/t+FrQ4jN3ETRQvO7dARYFtULXZlAnd3dsCpqO
PCMUEnqadUSsUC8Nyq9TtcRyqY7rAjzPN2OzxevfFd/wL4wvYDnm1FoTNG4z1fXVOqLwBvXi+EB0
epL9O7YG+L/BiwUNil1akwI8JcAHgjI2pK6nxWMoaFLM64Knmtt4xUrfG+CiAN8PmoqaupJX5fh8
gCf5JrTR4n21LGjzsJszqKvFYyAohf3zgiYBmI1dIXg8LcB3g7PqjuVYHpRG211XtluxbswO8JJ4
fw1mUG/bx2CAqwOcG58BZvsvVu7uAE8M8GW3PMZ8/G3QoKnZHsX7rBXg7KCZeg9nUHfbx3C8908L
Gr8x27cwchwWtFeFxzzGdtwZtBOcWx+2X2JdWRrgnQEeCHnNcPxEgONdn22/xIoyN8BlmVXkKhxb
g1bnewDSxiTedwuCtja+P+Q1S+vDAZ7gIGJ7FSvIpKDpupsyqLhVOgYCfDNocNQ3mu238PhjZlBy
0nszCyLvD96QyvakUIGfHjSAlrrCVu3YEM9dr28yOxCx3rSCUv1fGuDuDOp1+1gTNC29x3VbulIX
IBeFCnEc8Erg/NRlqpjtwBeAO4B+cM4SG7tYZwKqT98ALgN+nrpc0cHAi4EXxUK6ipvEN595QXsE
bM/gbadqx5oAZwR1/5mNS6ElMiW2am/IoI6HoC61KwOc4ABiwOMq69sCrM+gklbteCwoEd3seC7N
OiLWp/ZarKsyqOshvmB+MdZ3J11sulhJXx3gFxlUzioe9wVN23XfsHVcvD+7gtaK/E8G9T0EbV39
twEmu843WHyDODPA94Kn7B7IsSXAZ4JSPvhtzCZEGDlOj2//OczOui8oxZGDSNMU3moWB/j34Cm7
B3rcHuBZwSt1rQTxvj0xBpHUdb8vwLeC9jpp5C6bjZyFFS90C5gBvB64CJidulwVtBO4FbgWPPRh
pbkdeDfwfdLWu8nA04HfQTO0fBPUXaEpPC3Aa0K+m9tU4fhp0HalZqUp9B6cHLSvSOokjAMB3hTi
IkOrsVj5eoL6Ujdm8BCu8vH54HTXlkC8jycFJTr8eQZB5JGg8ZBGTSRpVBdW4cIuRM3OqanLVGGr
gJ+iBV9mKQygRYZvBu4hbQ/SIcDrgCeRuCBlakwAKVzQ6cBTgZehPkw7MDcCV4BXU1n5CnVuAPgJ
8MfAXYmL9WLgucB8aEYQaUwAKTgRDcBNT12QiltJ+hvWGqyQ9mQncA3wDuDOxEX6U+DX056Z8jQt
gByK3hCW4Rfn8fgxcHXqQpi1dASgD/ga8M+kfbGZDTwTvajWXiMCSGxKtlDX1RtTl6cGrgduAEdh
y0MMIluB/wQ+CdyfsDgXoe6s2m+F24gAEp0OvApYlLogFbcZZdxdn7ogZkXxZWYD8Nl4rE5UlFko
gLw49TmZaLUPIPENYAZqVj47dXlq4GrgFnDrw/IT6+TDwGdQOvhUTkYB5LA6t0JqHUAKF+5ZwCV4
2m4nXItaIGY5uwf4PJotmMpT0N5C3aGmeeJqHUCiJcClwGmpC1IDO4AH41ezLBVaxtcC7wTuS1SU
w4GXA2dS0wZ7bQNIjPbdwEuBc1KXpyZ+CDwANb0brDZi/RwErgPeC2xKVJSjgD9A4yK1a4XULoDE
FAft59uZwMXoTcDG79vAitSFMBuDDcDXga+igFK26cC5wPOAXmjGAsPKageQmKMplx3M6nAMB3h+
XftyrZ4Kz4OTAqwO6fb8WRFgSajZtge1aoEU1nt0Ay9BCwZt/AJqeazBL1ATpvCw29fRtZdjT/9P
kwXgbuA1pJt+PgfNyprRLlAd9KQuwARoAYcBbwKOSF2YmhhGXQAPg8c/JkoLCHq2dKHujqnoZagr
fi0ePfFo/7kL2IYW0+1A6T36UbfNcFOvWTynxPPxQ+BdwJ8DB5VclFnAW1E38BZqEkPqGECmogpy
AjVrYSU0jGa0PJq6IFVWaCFPAWYCc9GDbBEap1sGLI3/rR002s/+1h6OrsK/GUIBYwhds+H2xwY9
QFejVuQqlO5jRfzeFmCwrkGmEJi3oam9pwIvjOe5zGIcgpYT/Cs1WYhbmwASb85e4BSU72pW6jLV
SEDJE/tSF6QqYn2chILEMpTm+xRgQfx+Lwok01C3xqz4b2cwMY28dtLBditlA5qZtC1+f2tQQPkF
mva6Kv6bASBUPbjEIDIMrAPej67HySUXoxf4LeA7wKOhBue1FgGk0Baci7JhLkxdphoZQhlOHwN3
X41WaFX0oOCwFLV+l6H6OAttd/qEeExKVNR2y2cKSje+dNR/HwY2oheFNSh4bEEvDbcF7f1yLwo+
lawHsczDAW4GPoyeFUeVXIQjULbeh1CQrrRaBJBoCsp3dQHe56OTBtAb05bUBclFDBo9qPvpBNSy
mMFIADkejcP1pi7rGHShwDJ/N//tHuBnqGWyHnggaCOnB4GtrWr25/8HCh5vRIG+LC20uPB/gVWB
agbjtsoHkELNPQx4A9W6aatgAKVv35a6ICnFejYN1bMjUaBYBpyNFqpW+TmwL0fHo+0B9AD8JdrK
9RGU/XYlGrjP+mTE7qydwBdRV9ZzSy7CUpSx927SZg0et8oHkGgacBZaNOiB884aQhV9Z+qClKXw
UtKF9nc4NB5LUT17Js2eIr4UTYkF1Y/7gO+hVd/LgZVBLZWBnAMJSgp6DcpZVWYrBNQKuRG4v8qt
kEoHkMKNfgxK1V7V65CznehhMJS6IBMt1qcuNJPvIDQz6mTg+cDTiHP47XG6GWmhvAmNl30FPZhX
xECyFRjK6eYsTO/9LGpVvqXkIhwEPAO4CXURWtniwqsZAX43g5XadTz6A1wfYEE817UTRo6eALMC
HBngZQG+GaAvwGDC1ctVPQbj15vivXlirENTCosdkytc+4uDJgqUfZ52BPjjKt9blW2BFE74GcCr
U5enprYBVxGn7+b0BjleYeTX6UGTLo5Eqbdfhrozekk3YypXgcLakn0YQuML70YtkNvQ+ocb0Hqi
5C3aQivke2hA/b0lF2EKauEeiWa4VU5lA0g0G21Te1bqgtRUHxpAH0hdkE6ID4viwrw5wPloJs4p
jKzJqFOsHKuwhz8Po7GO+9BK9+J53NPX9hHQ4PqvA09HKdZzWki3Dfgu2g73pSV/9oUouL63imMh
VQ8g56JKaRNjAM2sSf622EHtPvuXoynfi9E6jSmpC5bYY6gv/i40M2gVWnS3CT1gB1Dg6EPBZE9a
e/l+O5hsTv3LFgsVo+QdwOWUH0AOBk5CLzObUp+PsapkAIkXvBd1X52aujw1NoQWlA2P9welFOtL
N+oqeC168TgardvoTl2+ErVnTH0XzZbagLqX+lFw2ByPLcB2FCx2Ek9h1d6O91cMIoMoV9YHgMso
dzZnO3vGF1Kfi7GqZACJnorm33va7sQZRg+SSo7xFQq9FOU+ei7amXIB9X0ejrYOjTv8DK1+fgi1
MtajlsUgNUip0SGr0KysC9Bi0LKeLceirqyvBE19rsz9VrkAUujHfiYe+5hoW4gPmNQFGatY4MOA
X0OB4yk0IzvzDuD2eKxFi/5uRt1Tm6r0cCpTIVfWcuBjKGvvtJI+fhIKWKejYF8ZlQsg0UnoZE9P
XZAa24FupiGozut6fDouQN1UzwCehd7w6moQJUG8l5FMuzeioLGG/Bfz5WYT2rrgRaiXo6zMFkeh
GYA3xkBWiVZhpQJIGBnzehHqN7SJsxW9xWY//lFolU5DLxZPBV5HuYnyyrYVtSqWo0V718W/127K
dVkKA+rrgQ+hPGdl7RsyFzgPWIJajZVoKVYqgERL0VTAg1MXpOa2owdS1hW5MEB+CJqS+3Y0WF5X
m1HX1E2oq+V6PI7RaTtRrq8VwDzKm2ixELgUpZvvr8K03koMQMeVmu1pgJfQ7DxEZelDU3izbIEU
6sQU1EV1GfBR6hs8HkObP30ZLXh8LfB9KjpGlbmAxv8+is55WQ4Bfgetb8s9dgAVCSAFM1CEXpK6
IA3Qj2bwZPdwigXqQjvKPQv4DNoutI5jYttRq+NjaKbOZWh8o93qCO03Kxu/wnkcAL5G+Xt2TEPj
d5XIKp59F1bh6dWNUmfPP9CfZWMyjAbSs1EY6whoAeDrgD9EgaNu6zkGUfD4B+B/UGtwe/y+A0Y5
NqDV6YeixJplWAD8CdpCemfu3VjZB5DCwFYP8LuUdyGbrp1+IkfPBt6MxjzquHXxIyhwfB8NqG4m
s2y2dRbPc4izob6Esl2U9dzpQZM/FqEdIrPOApF9ACkMki5CsyKannKiLMMogGTRhRULMR/4Y5Ru
YiH167J6GI1xfBHtwbIRGHbgSOohtCPnUaglUoapaEZW++UhW9kHkGgyWgw2J3VBGiSQSRLFOFj+
ROD30RhYHWfg3YzGOb4NrHDQSK+lVghof5OnUV4AmQL8NvANHEAOXOHVdwbwCjQ7wcoRiP3tKQuA
Wp8no8HjF1L+znFl+DbwETR1dLODR3buQIszz6Kcl9hu9MJ0GNrdMdvuy6wDSNSLdhw8riLlrYuk
AWRUwszfQ7sCzkx9UjrsPrQI8BPAj/BajuwUxmCvBM4EnlPSR3ehBbF3klfq+18pZO7moCX+Hvso
V3vzoCQfjPqBz0UzUl5EvYLHMFoI+CHgL4EbWg4eubsJZevdWdLndQMvQWO/eQxE7ka2AaRwwg4G
fhMHkBRKr7fxA6ejJIh/ATyPel37PpQw7y/RQrWHHTjyFq/PEFr1X1aywxZqfS8l4+d0tgWLJgNP
oH6zbWyUwr7QM1HQeBeaiVKXbsshNMvqSuA1aGbPdgePSrkB7aVSptPQjMMs5R5AFqA30botEquK
Up5vhWbOLDRZ4v1oP+26PF/bacLfDbwa7fiXZYoY26sdjCzoLMsLiUlBc+zGyjKAFE7UEvS25gBS
vhYl1I/CtZ6CZlq9H+UEqpPbUZLHj6FNnAIe86iqH1PuzoFPRrn/sqwuWQaQqAfNu56XuiANNqGB
e9Qb1evR3PfJZHqzHKA7gA+i/bb7WoX8VVYdhet1P5rSW6YT0ZTe7OQcQBaivR0sjQlvgRRuyhcD
r6J+STLvBf4N5VPqc9CohX40/XpliZ/5PODU1L/47uQcQI4DXp66EA3WYoIHsGML5KnAG8j0BhmH
R4CPA58Dtjh4VF/hGi5HLcqyHIdmY2U3DpJdACmcoMVoBpalMWEBJM646gKORuMe56J9oeviMbQ4
8LPAegeP2nkYJbos83l+CMrIkZXsAki0kPpuDFQVExJACnt5HIRSsV9IhjfGOAwBnwb+HXjIwaOW
BlA31l2UF0SOIsON9HINIMegvT8snW60/qZjz8DCfh6zUHqSl1Gv3FYBZdL9IHCfg0f9FK7papRk
sax0P09BqVSyklUAKYTyo1HiMkunF7USOvIcHLXW45VoB8E6BY9BlAzxHWgveau3DWgxaFn7dSxB
WzdnNQ6SVQAplCnL/r6GmYzGoTr5Ij0ZDZq/h3rlthoEfoL2s74H6jUP2XZrAO3X8TDlLQqdTWZb
WuQYQBaR6ZznhpkKHEEH6kjhjelItJNgnQbMh4Ffou11vcK8WTaifGZlrUzf1QrJRY4B5HiUxsLS
mob2JBhXHSkEj/nAs4CLqFdmgRXAX6NBVe9X3gCF67sNuAqlOCnD8agFn003VjYBpHBCzka7f1la
M9AK2C7oSIV9OkqQWKfgsQ0l2PsWcf94B49GGURb3m6inGf6YrS5WjayCSBRN0pdklu5mqgLtRo6
cS2OA16AusXq5BcoKO5wepJmKVzrHcD/oLU/ZZiDJrdkIbcH9eHUc7/rquphHLmp4ivZFNR1dUnq
X6bD7kYrze9MXRBLagC4GthS0uctBE5K/Uu35RZAjqN++ZCqrBu98YynnjwfpSqp06wrUEK9r6D9
qnPpkrbyDaKWaF9Jn3cU8OzUv3RbbgHkDDKbZdBwk9DMqTGPW8Qn6uFo0LxukyJ+AHwG2OBuq8YL
wKOU14U1HzghfnAr9ZtLFgGkcBKW4fTtOZmKVr/2juV/KqQruQS4IPUv0WGrgP9C3RbWYPHlIaAJ
FDcCm0v66BlksktrFgEkmkomJ8V2mYYCwOQD+H9PBS6mfl2S3wC+jrquzEBrf74FrCnp86aQyTa3
OQWQRdSvn7zqetGA3VTYv47+MLKPyMvQbmp1shztab4idUEsKwG4jfK6sWagdE/J32FyCiDHoj3Q
LS/t6bxjGQc5Aq3nqVOuq20oBctVkMGdazkJaP+XsmZizQVOIYNqmDSAxH0h2k7HKUxy1I1mfuy1
Gytey3br41Lqt5fLf6JkiWWlrbBq6UdTu7eW8FkL0AtaF4kH0nNogbSj6NkoiaLlpQfNjpu2H/+2
hSZBvAR1SdbFABo4d6JEe5yWjvYz/LuU073Zi3YonNAdQ/dHDgEE1Md+IAO1NvF60ULAmbD7cZDC
93qA55LJAF+HDKEpu2VuHmTV9FPKG0jvRV1ZSd9ncgkgcxnjVFErTTfa4Gv+Pv5dC82i+33q1foY
BL6M+rjd+rC9eZDyBtJ70TqrpM/wHAJICzgUTU2zPE1GWQL2NkuuF41jLSGPetUJA8D1KF37ztSF
sey19wgpIzvvNLSgMGly0lxu9CfgDaRy1o2SIe6ta2oW8KfUa+bVDuBTwDpw68P2rFA37kAtkYk2
A6V2TzoOkkMAaaEpvF4Dkq8u4NeIkxyKAwHxz5PQTK2zqE9X5DB6EFyLZ17Z/ruH2N05waajyS09
kG5wLpcAcipOYZK7+ah7aneTHeYAL6ReOw0+hpIlrsep2m3/PYT2S59oXWg67wFny+5UIZKIEbO9
bmCf6wwsC0+hMEBeeOtZgKbu1qX1AUqQ9znKy7Jq9bCe8gbS2xNXmhdACiZnUg7bt+eghJfF4NGF
xkaWUp/ruB24BQ2IOueVjcVmyuvy7GL82y2MuwApteIJqNM2p3V2NEpTUqw3s9HWt3V6zq4A/om4
x7nZGATKm7HXjVr/yZ6fOQSQBdSr77zuzkB7hLQdAlxI+rrUSauBm9FAutlYbaCcrs9u1KXc2ADS
hQbPky/Jt/32KuD8wt8PQ11bdWmB/AL4CJrTb7bfCjfAvcB9JXxkD5rYkuwFPHUAaaE90N0CqY6p
qCtrNrpui6jXC8BK4DugHEd1iYpWqgdQPZpoPag3INn9lzqAdKFV6A4g1XI+cA5wEPXa8+MBlK59
M857ZQfuEdQNOtEmoQwRyWY/pn5z7EL5XOo0/bMJTkVpS4bQroN1sRy4AerTH2dJPEo5a0F6UBaP
SaA3nrLrbQ4BZCleA1I13Wjm1TQeP6BedWtQEDEbjy2Ut7nUVBI+x3MIIEfiRIpVdCZwfOpCdNgW
9PZoNh7DlLcAtYWeny0SdLsmCSCjFqHNxz0GVbQkdQE6bAdO2W7jVHiKb0Ez+SZ6fLeF8gh2k2Dd
UupBdC8gtFzcCtyUuhBWG2spZyZWexfQJI2BlAGkFX9pv/BZDu4G7kxdCKuNHZQzDtJCvTiNCyCk
+qXNdmM1sCp1Iaw2ygogoDGQJM/y1C2QbtwCsTw8hncdtM7ZAWwt4XNaaCZW4wIIeAGh5eHeeJh1
Sh+wrYTPaaHp9EnGk1O3QCbhFoildzsxd5Ero3VIH+WldZ9GA1sgLbQC3fespbaCclJPWHPspJwA
0t5UygHELJG1wMbUhbBa6UfjIGWYTkO7sJzCxHKwiXIGPK05+ilnNXq7BdK4AAIeA7E8eN9z67QB
ypnVV1yJXrrUAcQpsy21XYnv/CZjHVRmAJlBQwOItwy11H6KFxBa5w2gbqwyzKKhAWQIt0IsrTuB
dakLYbUzSDnbIje2CyvgFoiltwLPwLLOG6K8ADKbBgYQ0Ek2S2kdnoFlnRco5/nWQl1YjUymOIy7
sCytbZTzpmg2EQJasJjkZdxdWNZ0O3FL2DqvnSy2DFtoYAABBxBLz60PmwhdlBNAAuqCTfIsTd0C
6cddWJZW6duAWiN0U864RDuANK4FElD3gQOIpTKAA4hNjLICCGgczwHErGRriGlMvArdOqzMFsg2
GtiFBeWt1DQbLQAPUd6eDdYs3ZSzYV6jZ2F5JbqltJryUm5bs/RQ3o6r22loC8TrQCylrXgMxCZG
D9rvaKK1WyCNDCDt/jszszqZRDkBBNSKbk4XVmHAchh1I3guvqXgsXObKJOAKSV8TkABpLEtEAcQ
S6WFg4hNjNnAghI+JwDrSdQVmzqADAH34R3hLA0HD5so84BDS/icdgBJ8hKeOoAMowBSxs5dZqM5
gNhEOQhYXMLnDAMbaGgLZBh4EK8HsTTchWUT5SDg8JI+azMNDiBr8BiImdVAYU3CdMpbid7oabyP
4rn4lsYUEu3kZrVXZr3qI9F6uhwCSLJc9tZ4hwJTUxfCaqcbmFzSZw2R8AU8dQABRU/vC2JlawFP
QF0NTodgnTSNcl5MArCR+AKeYjAvhwBS1ubzZqMdjFsg1nkz4zHRBoB7SPj8TBZAYrQM8bgDpzSx
NDwGYp02Jx4TbRC4nyYGkIIA/AzYlLog1khlZUy15lgMLCrhcwaBlTR8DCQAdwKPpS6INdJU8rgP
rD6OBZ5YwucMAstpeAABeABv7GNpTKO8rKlWY4WJGIuBhSV85CCwAndhsRrnw7I05qEgYtYJXcCM
kj5rCC3ETrYMIocAAlqK73QmlsIyFETMOmEe5czAAr18byXhMohcAshO3AKxNE4FDktdCKuNxcD8
Ej5nGFhLfPFOldAtaQCJmezaXYer8P7UVr6TiWm3vZjQOuAYyknjvhW4kcRpoHJpgYCm8q5OXQhr
nCnArNSFsGorvHycBCwt4SO3A7eQOA1UTgHkbpRY0axsc/CKdOuMY4C5JXzODuAuEqeByimArMSL
CS2Nw9D+DWbjMZnyFqb2o72UHECih/BiQkvjaMrZPc7q7TDKm4E1iHpsHECiLXgmlqVxFnB86kJY
5Z1KOQsIQYEj+aSjnAIIaBxkY+pCWOPMI07l9UwsG4eL0LqiifYY8CM0gB5S7smcRQApnIBbUHpi
s7Itxt1YNkYxnXgLjX8cSTlZDdYA15DBPkpZBJCCO9FgulnZngycnroQVkkt1IKdXtLnbQJuJYMG
c24B5CFgfepCWCM9CTgNMrgrrWpaaPxjdkmft51MXrRzCyDb0WC6WdkmA4dTXiI8q49u4LmUM4Ae
0Et2FhvwZRNACuMga/B0XktjMXBC6kJYNcSWagttB/A0ypnCuwq4KX5w0gF0yCiAFNwG/DR1IayR
jgPOB3dj2X7rAg4Bekr6vAfRDKws5BhAluOZWJbGIvQmOY10CU6tWnqAUygvFc56lMIkCzkGkFVk
MkBkjbQYOBc0PdMtEdudQr2YDLyA8gbQt6Ju/izkGEAGgA24F8HSeDJwGW6B2L61UCbn8yhnCm8f
8DAZPRuzCiCFO/Z24Pupy2ON1EKtkKNwELG9mwycSHnbAdwB3AD5VMysAkjB3cQTZZbAIuAVlDcw
atU0E7iU8sY/7gJ+kvqXLso1gKwF7k1dCGusBWhe/2w8DmKjFOrDXOBZqCVShrVkNj6cawAZRrsT
eoMpS6HdjXUOmuNvNtoU1M15EOX0KK1DM1STr/0oyi6AFE7OSjwOYunMBV6Ddit0K8RGm4+y75bV
zXk9Ga3/aMsugBQ8BFybuhDWWFOAZ8SjjAyrVgGFF4lDgBeiNCZl+CUZrf9oyzmAbEJNNrNUpqEp
vYsgo7mTllovsARl4C2jRymg9XHZ5QnMOYC0k4atS10Qa6welOL9GZS3UMzydyhabFrWcMTNZJqd
I+cAAhoH+Rja/9cshUnAX6A8WW6FNFjh2h8PvL7Ej/4+6sLKZv1HW5YBpHCS1gP/i7ZuNEuhhbqw
zkMzbhxEmm0mcAzlLR4EjX08nPoX350sA0jBAMo+uRbft5ZOF/BnwFNSF8SSOwm4uMTPW4+CR5Yv
0dkGkFGtkC+gPDBmqcwDLkHdF9YwhbfXk9D6oLJ8lTj7KrfuK8g4gBQ8Bnwd2Jm6INZ4F6O5/7Pc
HG6ko9C2x2UuLr2azFafF1UhgPSjtCar0Qp1s1TmAr8FPB/cp9oUhev8dOA5JX7s3ejZ15/6HOxJ
1gGk0GTbAlyJcuGbpXQ88JvoTdSaYybaOOqwkj5vCHVfrYI8u68g8wBS0Ad8Ge+Vbnk4D3gVMNut
kMY4j3JfGoaB76Ax4GxVJYAMonnQno1lOZgJPBt4EdAd8n1BtHGKD5sWGvsqaxbeMJp9uhLNRM1W
9gEk3pkB2AZ8g8wjsjXGccAfAGcAXd7+ttZOQms/yrID+Bfisy7nt5PsA0jBIJrO+0jqgphFpwAf
BZ5AvJccROojtixbwOuAM0v86B3A98gw99VoVQogAeWDyWpPYGu8Y4APok2oWuDKWXWBX0lbchrl
rTwfQLOvsl08WFSJABJfAwI6oR8FfpG6TGbRFOCpwP9F03ytHlro+fgHwJNK/NxNwMeJM05z7r6C
igSQUa4hTm0zy8Qs4KXAq3EQqYsu4GjgLMrNe7UN+C4VWThdxQCyGQcRy0sLJVq8DC0080r16usF
/gg4osTPfBT4LzTbtBKLpisVQFojXZNfB36WujxmBV3oYfMnwK8B0xxEqides240MeICym19PAJ8
ljh1N/fuK6hYACm4A60L8T4hlpMWmpn1R6glMsNBpJJmAG8GDi7xM7ehjaPupELzMMraEL5jWkDQ
Cb4e5aZxSgnLTXu3um7gWwG2VOFtsulGtT5ejgJJWZYDXwQGWw4gpbgGBxDL1znoYdQFfNNBJG+F
J/Z84JWUGzwCanlcm/o8jFUlA0hshWwEbkHzpRelLpPZbpwNTEaB5AoHkexNAk4F3kq5z8bl6IV4
e9XqRyXHQApvC98CPpe6PGZ7cSrw/4BfR2MiTnmSmcL1WIamYpf9XLwZ+O/U5+FAVDKAFKL0ajQb
a3vqMpntxfHAX6C1IrNw7qxsFK7BDDR29RuU+1zcgiYErUl9Lg5EJQPIKNeixGNmOTsSeAfwj8Dh
6N5zEMnHWajrqrvkz70S+ApUY9ruaJUNIIWTvRK4IXV5zPahCzgEtUK+DpyPxkcsvUOAZwAnlPy5
fcBPqHBqpsoGEHhcELkF5cjyC53lrIX2EjkB+ADwRmChK20ahfN+EfDbCYrwZdQCqWTrAyoeQApW
ApfjAGLV0EJB5K2oW+uMURlgrTxPAi5EqWjKtBmlbK9s6wMqOo23KE7pHQLuQjMZLq7D72WNsAxY
GL9+HrgywCNVfRutihioJ6GNot6Auq/KdjlwIxCqfL2rXPZdYoXoRYu3Lqfc/DVmnXAXcBXwffRm
urlKK5JzV9iadgZwejzORdvUlt36WI8C1xXAcJUfwrV4U4+tkH7g52htyMVonwazqnhiPJ6HZhX+
MMCtaKC10m+pKRXSk8wHnoy6rF6IMlhMS1Sky9GzqtLBA2rSAoFdFaUHOBGlRD6qTr+fNcpONDvn
o6ib44H4PVfo/VToploIHIu2pH0t6i4se6pusVjr0Uy8a4Ghql/PWrRAYFcrZBBtB3kF2sd4Tupy
mR2AycDT0EPvq8BnUAbqdUGLZiv/5joRCi+R04F5KL3+xcDrKTe31Z4MAl9C3ZWVDx5QsxeaWIG6
gKXoxnty6jKZjdNwPK5DgeRatOHQDiq0b8REKIxrdKGgOx3lxXs68Ao0zhFI1+IYbR3qorwFZd2t
vNq0QAoC8BDwaWABsDh1gczGoSse56AWyaNoIeInUQbXnXEW4q6ZwHV4MO1JIWi00+X3om6q84G3
oFTsPSig5LRMYSva6/xearSPUe3qWqGCHYRaIU9LXSazDgpo86GtwD1owP0aFFiGRv27yt/ghfu5
qAcFjXOBV6ExjploP/pcWhujrUbThe+hJt1XUM8WSNs6NAg5DzgudWHMOqQ9FXUGqttLgA3x+Arw
v8D9QF9dHlLRfDRB5tnAU1GwmI3SkOSeEmYd8F40GWJonD8rKzWrYyPim8ts4BPAJanLYzbBArAC
7Y+zDfWzfzd+fbQqN3phHHMOevE7D20TPB8FjcWUv25jvH6Btjh+mJpNgKhtCyTOytoMfApVurNS
l8lsArXQrKMj4t9PRQ/fB4FNQQPvt6FZiquATSTuSonBYgpqSS0GjkZrYRahFtYh8XsHU91n1YOo
J+QRahY8oLoXZSy+DRyDmvqHpi6MWUkWxOPs+PcdaN+JB1B//GY0AL8C7Yi3Hu1NsS3+2/74/x3Q
IsbC2MUkFCSmoqAwG92LT4x/n4paFoeg2ZNLyWPKbScMADehTe+GUxdmItQ6gMRWyABaF3IS8JrU
ZTJLZCpqlZw66vsrUWB5BAWVdhDpQ0FkKGZ52M7uZw8V0630oIf/JDSYPQmNT0yL35+JWhvtlkbd
s0XcjTLubqhby6Ot1gGk4B7gm2iq39LUhTHLyJJ47E0gtlh28/3i18koD11Tnit7sxOt2fnv1AWZ
SLW/0LEVAsq7vxB4N2ly4JhVVQtndRirG1HrY0ddWx+Q10KbibYFuBp1Z5mZTZR+NJ366tQFmWiN
CCCFN4A7gP9Ag4RmZhPh39Cq89prRAApCMCPgbcxMsvEzKxTrke9HA9CjRfaRY0JIIUL+SjwNTQm
MpC6XGZWK18CfgD1Dx7QoAACuy5oQFMX34emJpqZdcJH0WzPxnSRNyqAwK4g0o827PkblEPIzOxA
BbTK//Mo224jWh/QwABSsB2lOfkvlNbBzOxADAEfoybb1I5FIwNIoStrE/Ah1BrxeIiZjVU/2p/l
CmBj6sKUrZEBBHbtSDOMpvb+O3Bf6jKZWaUMALcC70CpYBrTddXW2AAyyhfRrKzHUhfEzCrjYeD9
6CV0oGnBAxxAaKkraxj4ezQe4q4sM9uXzcA3gMtR4slGanwAKViNNp/6ZuqCmFnWAtqo6+38aoLJ
RnEA4XH9lj8CPokSoZmZ7c4PgT9Fe6gAzRv7aKt9Nt79Vcja+y20A9qRaEMeM7O2n6MFg7egzbbC
OH9epbkFUlBYZPhV4B9Tl8fMstIe9/gqMNj04AEOIHuyAfgCCiKNryRmBmi9x8eBbU3tshrNAWSU
QsV4EK0u/Qy738rTzJrj68CHialKTBxAdqOwUv1+4J/R5jBO/27WTP8L/BNwAzR3wHx3HED2IFaS
AeAXwHvR4JnXiJg1yy2oK/t6cPAYzQFkL2Jl6QOuQc3Xu1HiNDOrt4DSG/0DcC3Q7+DxqxxA9iFW
mp1oK9yPo24tD6yb1VcA1gIfAK4Ctjh47J4DyD4UIsUwytz7GWBV6nKZ2YTZjPb2+BzeL2ivHED2
YdSbxxBq0n6BBqZuNmuAbWhL2r/HwWOfHED2Q0z9HtDRB/wd8FnUKjGzeuhD4x2/j9KUBPDA+d44
gIxBoSJtBt4NfCR1mcysI4bQdN23AA8RXw4dPPbOubDGqJAz62HgffHbv5e6XGY2Lt9BCRLvcdDY
f26BHIBCBbsXzdT4cOoymdkB+zbwV8DPHTzGxgHkABUq2j2oJfIRvEbErGq+jcY0f5y6IFXkADIO
o1oi7wI+RcM3mDGrkGvQbKsfgMc7DoTPWQcU1oosAN4JXArMSV0uM9utgPJa/TmadeUH4QHyeeuQ
GERawAzUGrkUbUxlZvnYhnYe/VPgp+CH4Hj43HVQIYhMAf4GeDmwCJ9ns9QCsAn4HvBnKM+Vb8xx
8vnroEIAAehFFfX1wOH4XJulEtDCwC8Db0d5rrxIsAN8/iZAGDmvk4E3o5Wty1KXy6yhHkaJUD+A
WiFeJNghPocTpDCwPh34TeAPgeNSl8usYe4D3o9SD20Cgh96neNzOcFiIJkJXAz8MXBK6jKZNcTP
0E6CXwM2tbwNQ8c5gJQg1tpZwIWoJXJ26jKZ1dw1qOXxfWCzH3QTw+e1JIWWyAXAW4FzgO7U5TKr
of9G4x0/Avr8kJs4TqZYkpiEcQtK2jaI0p6cg2Zrmdn4PQh8E/go2svcb8gTzAGkRDGIbAO+i4JI
H/AMYGrqsplV2DBwG/CfaLB8lQNHORxAShaDSB8KIpvRn5+NVrCb2dgMADcBH0Stj8ccPMrjc51I
YdHhE4C/RbO0HETM9t824Gbg/8Sv/X6glcvnO5FRq9ZnoyDy8vhnD66b7dkgsBqlJXkb8AhxKwU/
0Mrl853YqPxZrwYuA47FQcRsd4ZRl9X70PqOneg28gLBBHzOM1BY3dQLnI/WijwndbnMMhLQ8+pL
KJ/VcmCnH2BpeRA9A+2bIEA/Wvj0KJqS+MbUZTPLxO3AvwGXA2uAQQeP9HwNMhNbI5OAJcCLgL9E
CxDNmuo/4vETvKo8K74WGSqMi8xD6U9eBjwTrxex5hgG7gE+g1aWu8sqQ74eGYuBpBc4DbgEeA3a
NteszrYCXwSuQuulNoIfVjnyGEjG4qLDfuBG4AFgA/BSNEvLKVCsbraiDLpXA58GVuCxjqz52lRE
3KSqBbwYrRc5B++5bvXxCPANNMvqO069Xg0OIBUT76pjgdeiYLIYj41Yda1HreuvoCSIG/xQqg5f
qwoqjI38GvC7wJnAwtTlMhuDrahL9qvAx4A7wA+kqvH1qqDCLK0AHAS8hJHpvtPwdbV89aMkolei
FsdPGVlN7opbMb5eFVYIJJOBZcCb0P7r8/C1tbwEtB/Oj4B/QIHjMTRd12lIKsrXreIKI43dKHCc
BrwHOA7n07I8DAG/BP4C5bFaj1oiDhwV5+tXE6NaI0cCTwXeApyQumzWaD9H28vegKbl7sCBozZ8
HWsoBpPZKHici8ZITk9dLmuUHwBfRi2OO3AKklryNa2xGEjmA6cCFwDPin82myhfB65DLY5b8Q6B
teZr2wAxkCxArZFno5TxxwBdqctmtdAPXAHciRYD3gZs98Ol/nyNG6IwRrIAeB5aQ3IKcDQaNzEb
iwCsRS2Nu4DPowDibWUbxNe6YWIg6QLmoE2rno9mbC0DZqUun2VvC1o5fh8a3/gCcD8w7IdJ8/ia
N1jMr9ULPA1l+j0TLUycn7pslp21wDq0fuNLwLV4YLzxfP0bbNSK9h6UY+t1wKVoj/a5eC1Jk+0A
NqExjk+hbqr7gEFivfEDpNl8/a0YSFookBwKXAT8NrAUBZMpuL40wSDQB2wDrgc+gbqqNsf/FnDg
sMj1wHYprGrvQgPrs4AnAC8AXo8G4Fu4VVI3w/HoQzOoPo5SjqxFgcSrxm23XCdstwqtkh4USA5C
XVwvQdvsemfE+rgO+Bwa31iNsuRux60N2wfXDdsvMaBMBQ4BDgeehFomF+CdLasmAN9DGXF/CawE
VhGTG/qhYPvLdcXGpNDNNRtN/T0KWIRWuF+IWipeoJifdShg3IpaGfegAfHNwJAfBHYgXG/sgBW6
uaYAR6CFiYtRYDkbLVKckrqcDbUJJTK8BXgItTBuRa2NbbhryjrAdcg6YtRMrsPRmpITUetkERo/
WZa6nDW2HXVH3Y8Gvx9AweNn8e8OGNZxrlM2IQpdXbNQS+RM4Ay0a+I84DAUUCalLmsFDaIuqQfi
18eAh9HMqZ8DDwJ9vrltormOWSkKLZSpaL+SM4HnotlcU4AZKLDMxd1eRUNoVtQGlEZkBwoat6DZ
U3cCa3ALwxJwnbNkYlCZhmZ2HY0G4s9CA/NdKM3KVNRqmU69B+eH0NjEVhQk+oEBFCx+hKbY3oVa
F1twwLAMuA5a6QrdW8X61yock1CyxyXA8cBTgPPQzC9QIOmOx6R49JJ3fR5mJCgMxmMofr+FZkb9
OB53oECxMf774XjaCqfOAcTScx20bIwKLC1GAkVP4ZiKurkWogBzNBqsPxkFmK7Czyj+rPbPa436
b+zhe6OLFgp/Ln5vb0fbEBrIvgUNdN+LZkatRbOl+hgJLEOMBJZdn+Ub1XLkemmVURhHabc+ehhp
fUwe9fdpqNtrFgo484CD4zEHBaL2MW3UMRUFmwE0u2lb/Lqj8HVH/P4GNAaxHrUYNqEupva/60eB
YSD+udgKaQcKcJCwCnKdtVopBJliN1c7sLSP9ve7Rh3F77WzFLcf8sOj/tz+ezs47K5rahgHBjMz
MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz
MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM6ub/w9lf1zQfwid2AAAABN0RVh0c3ZnOnRp
dGxlACAgICAgICAgIDgRI04AAAAASUVORK5CYII=";
