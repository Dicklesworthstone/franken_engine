//! The options of a request beside its method, headers and body, and what they
//! make it send.
//!
//! As in Node there is no page that a request belongs to and no cache that it
//! could be answered from. So `mode`, `credentials`, `keepalive` and `priority`
//! do not change what is sent; `cache` asks the caches on the way for a fresh
//! answer, and `referrer` with `referrerPolicy` becomes a `referer` header.

use super::*;

/// An option that takes one of a fixed list of texts, in the order in which
/// Node lists them.
pub(super) trait FetchOption: Copy + PartialEq + 'static {
    const CHOICES: &'static [(&'static str, Self)];

    fn named(text: &str) -> Option<Self> {
        Self::CHOICES
            .iter()
            .find(|(name, _)| *name == text)
            .map(|(_, choice)| *choice)
    }

    fn text(self) -> &'static str {
        Self::CHOICES
            .iter()
            .find(|(_, choice)| *choice == self)
            .map_or("", |(name, _)| *name)
    }
}

macro_rules! fetch_option {
    ($name:ident, default $default:ident, { $($choice:ident = $text:literal,)+ }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub(in crate::baseline_interpreter) enum $name {
            $($choice,)+
        }

        impl Default for $name {
            fn default() -> Self {
                Self::$default
            }
        }

        impl FetchOption for $name {
            const CHOICES: &'static [(&'static str, Self)] = &[$(($text, Self::$choice),)+];
        }
    };
}

fetch_option!(FetchCacheMode, default Default, {
    Default = "default",
    NoStore = "no-store",
    Reload = "reload",
    NoCache = "no-cache",
    ForceCache = "force-cache",
    OnlyIfCached = "only-if-cached",
});

fetch_option!(FetchCredentials, default SameOrigin, {
    Omit = "omit",
    SameOrigin = "same-origin",
    Include = "include",
});

fetch_option!(FetchDuplex, default Half, {
    Half = "half",
});

fetch_option!(FetchMode, default Cors, {
    Navigate = "navigate",
    SameOrigin = "same-origin",
    NoCors = "no-cors",
    Cors = "cors",
});

fetch_option!(FetchPriority, default Auto, {
    High = "high",
    Low = "low",
    Auto = "auto",
});

fetch_option!(FetchRedirectMode, default Follow, {
    Follow = "follow",
    Manual = "manual",
    Error = "error",
});

fetch_option!(FetchReferrerPolicy, default Unset, {
    Unset = "",
    NoReferrer = "no-referrer",
    NoReferrerWhenDowngrade = "no-referrer-when-downgrade",
    SameOrigin = "same-origin",
    Origin = "origin",
    StrictOrigin = "strict-origin",
    OriginWhenCrossOrigin = "origin-when-cross-origin",
    StrictOriginWhenCrossOrigin = "strict-origin-when-cross-origin",
    UnsafeUrl = "unsafe-url",
});

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::baseline_interpreter) enum FetchReferrer {
    /// The page that made the request; there is none here.
    #[default]
    Client,
    None,
    Url(String),
}

impl FetchReferrer {
    pub fn text(&self) -> &str {
        match self {
            Self::Client => "about:client",
            Self::None => "",
            Self::Url(url) => url,
        }
    }

    pub fn url(&self) -> Option<&str> {
        match self {
            Self::Url(url) => Some(url),
            Self::Client | Self::None => None,
        }
    }
}

/// What a request keeps of its options.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::baseline_interpreter) struct FetchRequestPolicy {
    pub cache: FetchCacheMode,
    pub credentials: FetchCredentials,
    pub mode: FetchMode,
    pub keepalive: bool,
    pub referrer: FetchReferrer,
    pub referrer_policy: FetchReferrerPolicy,
}

impl FetchRequestPolicy {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What a program may see of an answer, by the servers that led to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FetchTainting {
    Basic,
    Cors,
    Opaque,
}

impl FetchTainting {
    pub fn response_type(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Cors => "cors",
            Self::Opaque => "opaque",
        }
    }
}

pub(super) fn same_origin(left: &Url, right: &Url) -> bool {
    // URL parsing has already normalized host casing, IDNA and default ports.
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

/// Whether nobody on the way can read what is sent to `url`.
fn trustworthy(url: &Url) -> bool {
    matches!(url.scheme(), "https" | "wss")
        || match url.host() {
            Some(url::Host::Ipv4(address)) => address.is_loopback(),
            Some(url::Host::Ipv6(address)) => address.is_loopback(),
            Some(url::Host::Domain(name)) => {
                let name = name.strip_suffix('.').unwrap_or(name);
                name == "localhost" || name.ends_with(".localhost")
            }
            None => false,
        }
}

/// A longer referrer is cut to its origin.
const LONGEST_REFERRER: usize = 4096;

/// The part of a request's options that decides about its headers, as the
/// request goes from one server to the next.
pub(super) struct FetchSender {
    cache: FetchCacheMode,
    referrer: Option<Url>,
    referrer_policy: FetchReferrerPolicy,
}

impl FetchSender {
    pub fn new(policy: &FetchRequestPolicy) -> Self {
        Self {
            cache: policy.cache,
            referrer: policy.referrer.url().and_then(|url| Url::parse(url).ok()),
            referrer_policy: policy.referrer_policy,
        }
    }

    /// More than the headers that this adds need in memory, with the copies of
    /// the referrer that are made on the way.
    pub fn header_bytes(&self) -> u64 {
        let referrer = self
            .referrer
            .as_ref()
            .map_or(0, |url| url.as_str().len() as u64);
        referrer.saturating_mul(6).saturating_add(1024)
    }

    /// The headers for a request to `url`. The referrer that one server gets
    /// is the one that the next server's is made from: a path that was left
    /// out once does not come back.
    pub fn headers(&mut self, url: &Url, own: &[(String, String)]) -> Vec<(String, String)> {
        let has = |name: &str| own.iter().any(|(key, _)| key == name);
        let mut added = Vec::new();
        self.referrer = self.referrer_for(url);
        if let Some(referrer) = &self.referrer {
            added.push(("referer", referrer.to_string()));
        }
        let conditional = [
            "if-modified-since",
            "if-none-match",
            "if-unmodified-since",
            "if-match",
            "if-range",
        ]
        .into_iter()
        .any(has);
        match self.cache {
            // The program looks after a cache of its own.
            FetchCacheMode::Default if !conditional => {}
            FetchCacheMode::Default | FetchCacheMode::NoStore | FetchCacheMode::Reload => {
                for name in ["pragma", "cache-control"] {
                    if !has(name) {
                        added.push((name, "no-cache".to_string()));
                    }
                }
            }
            FetchCacheMode::NoCache => {
                if !has("cache-control") {
                    added.push(("cache-control", "max-age=0".to_string()));
                }
            }
            FetchCacheMode::ForceCache | FetchCacheMode::OnlyIfCached => {}
        }
        let mut headers = Vec::with_capacity(own.len() + added.len());
        headers.extend_from_slice(own);
        for (name, value) in added {
            append_header_field(&mut headers, name.to_string(), value);
        }
        headers
    }

    fn referrer_for(&self, url: &Url) -> Option<Url> {
        let source = self.referrer.as_ref()?;
        if matches!(source.scheme(), "about" | "blob" | "data") {
            return None;
        }
        let mut full = source.clone();
        // A URL without a host has neither name nor password to remove.
        if full.has_host() {
            full.set_username("").ok()?;
            full.set_password(None).ok()?;
        }
        full.set_fragment(None);
        let mut origin = full.clone();
        origin.set_query(None);
        if !origin.cannot_be_a_base() {
            origin.set_path("");
        }
        if full.as_str().len() > LONGEST_REFERRER {
            full = origin.clone();
        }
        let exposed = trustworthy(&full) && !trustworthy(url);
        match self.referrer_policy {
            FetchReferrerPolicy::NoReferrer => None,
            // Node compares the referrer with the request itself, not with its
            // URL, and so never finds that the two have the same origin.
            FetchReferrerPolicy::SameOrigin => None,
            FetchReferrerPolicy::Origin | FetchReferrerPolicy::OriginWhenCrossOrigin => {
                Some(origin)
            }
            FetchReferrerPolicy::UnsafeUrl => Some(full),
            FetchReferrerPolicy::NoReferrerWhenDowngrade => (!exposed).then_some(full),
            FetchReferrerPolicy::StrictOrigin => (!exposed).then_some(origin),
            FetchReferrerPolicy::Unset | FetchReferrerPolicy::StrictOriginWhenCrossOrigin => {
                if same_origin(&full, url) {
                    Some(full)
                } else {
                    (!exposed).then_some(origin)
                }
            }
        }
    }

    /// A server that sends the request on can set the policy for the rest of
    /// the way.
    pub fn follow_policy(&mut self, policy: Option<FetchReferrerPolicy>) {
        if let Some(policy) = policy {
            self.referrer_policy = policy;
        }
    }
}

/// The last known policy in the `Referrer-Policy` headers of an answer.
pub(super) fn referrer_policy_of<'a>(
    headers: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Option<FetchReferrerPolicy> {
    headers
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"referrer-policy"))
        .flat_map(|(_, value)| value.split(|byte| *byte == b','))
        .filter_map(|token| FetchReferrerPolicy::named(std::str::from_utf8(token).ok()?.trim()))
        .filter(|policy| *policy != FetchReferrerPolicy::Unset)
        .last()
}

/// Ports of services that a request could be mistaken for a command to.
/// Fetch Standard: https://fetch.spec.whatwg.org/#port-blocking
const BAD_PORTS: [u16; 82] = [
    1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102,
    103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465,
    512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993,
    995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668,
    6669, 6679, 6697, 10080,
];

pub(super) fn bad_port(url: &Url) -> bool {
    url.port()
        .is_some_and(|port| BAD_PORTS.binary_search(&port).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(policy: FetchRequestPolicy, own: &[(&str, &str)], urls: &[&str]) -> Vec<String> {
        let own: Vec<_> = own
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        let mut sender = FetchSender::new(&policy);
        urls.iter()
            .map(|url| {
                sender
                    .headers(&Url::parse(url).unwrap(), &own)
                    .iter()
                    .map(|(name, value)| format!("{name}: {value}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .collect()
    }

    fn referrer(url: &str, policy: FetchReferrerPolicy) -> FetchRequestPolicy {
        FetchRequestPolicy {
            referrer: FetchReferrer::Url(url.to_string()),
            referrer_policy: policy,
            ..FetchRequestPolicy::default()
        }
    }

    // The expected headers are those that Node 26.15.1 sent to local servers;
    // the rows with an outside address follow its source.
    #[test]
    fn each_referrer_policy_sends_what_node_sends() {
        use FetchReferrerPolicy as Policy;
        let same = "http://127.0.0.1:81/from?q=1#h";
        let other = "http://x.test/from?q=1#h";
        let secure = "https://u:p@x.test/from?q=1#h";
        let first = "http://127.0.0.1:81/";
        let second = "http://127.0.0.1:82/";
        for (policy, source, expected) in [
            (
                Policy::Unset,
                same,
                [
                    "referer: http://127.0.0.1:81/from?q=1",
                    "referer: http://127.0.0.1:81/",
                ],
            ),
            (Policy::Unset, other, ["referer: http://x.test/"; 2]),
            (Policy::Unset, secure, ["referer: https://x.test/"; 2]),
            (Policy::NoReferrer, same, [""; 2]),
            (
                Policy::NoReferrerWhenDowngrade,
                secure,
                ["referer: https://x.test/from?q=1"; 2],
            ),
            (Policy::SameOrigin, same, [""; 2]),
            (Policy::Origin, same, ["referer: http://127.0.0.1:81/"; 2]),
            (Policy::StrictOrigin, other, ["referer: http://x.test/"; 2]),
            (
                Policy::OriginWhenCrossOrigin,
                same,
                ["referer: http://127.0.0.1:81/"; 2],
            ),
            (
                Policy::UnsafeUrl,
                secure,
                ["referer: https://x.test/from?q=1"; 2],
            ),
        ] {
            assert_eq!(
                sent(referrer(source, policy), &[], &[first, second]),
                expected,
                "{policy:?} {source}"
            );
        }
        // From a private connection to one that others can read.
        for policy in [
            Policy::Unset,
            Policy::StrictOrigin,
            Policy::NoReferrerWhenDowngrade,
        ] {
            let rows = sent(referrer(secure, policy), &[], &["http://y.test/", first]);
            assert_eq!(rows, ["", ""], "{policy:?}");
        }
        for (source, policy, expected) in [
            ("data:,x", Policy::UnsafeUrl, ""),
            ("about:blank", Policy::UnsafeUrl, ""),
            ("file:///a", Policy::UnsafeUrl, "referer: file:///a"),
            ("foo://h/p?q", Policy::UnsafeUrl, "referer: foo://h/p?q"),
            ("foo://h/p?q", Policy::Unset, "referer: foo://h"),
        ] {
            assert_eq!(sent(referrer(source, policy), &[], &[first]), [expected]);
        }
        let long = format!("{first}{}", "x".repeat(LONGEST_REFERRER));
        assert_eq!(
            sent(referrer(&long, Policy::Unset), &[], &[first]),
            ["referer: http://127.0.0.1:81/"]
        );
        assert_eq!(
            sent(
                referrer("http://127.0.0.1:81/r", Policy::Unset),
                &[("referer", "mine")],
                &[first]
            ),
            ["referer: mine, http://127.0.0.1:81/r"]
        );
    }

    #[test]
    fn a_redirect_can_set_the_policy_for_the_rest_of_the_way() {
        let url = Url::parse("http://127.0.0.1:81/").unwrap();
        for (header, expected) in [
            ("origin", "http://127.0.0.1:81/"),
            ("origin, bogus", "http://127.0.0.1:81/"),
            ("bogus", "http://127.0.0.1:81/r?q"),
            ("no-referrer, unsafe-url", "http://127.0.0.1:81/r?q"),
            ("", "http://127.0.0.1:81/r?q"),
        ] {
            let mut sender = FetchSender::new(&referrer(
                "http://127.0.0.1:81/r?q",
                FetchReferrerPolicy::Unset,
            ));
            sender.headers(&url, &[]);
            let answer = [(&b"Referrer-Policy"[..], header.as_bytes())];
            sender.follow_policy(referrer_policy_of(answer.into_iter()));
            assert_eq!(
                sender.headers(&url, &[]),
                [("referer".to_string(), expected.to_string())],
                "{header}"
            );
        }
    }

    #[test]
    fn a_cache_mode_asks_for_a_fresh_answer_unless_the_program_did() {
        let policy = |cache| FetchRequestPolicy {
            cache,
            ..FetchRequestPolicy::default()
        };
        for (cache, own, expected) in [
            (FetchCacheMode::Default, None, ""),
            (
                FetchCacheMode::Default,
                Some(("if-none-match", "x")),
                "if-none-match: x; pragma: no-cache; cache-control: no-cache",
            ),
            (
                FetchCacheMode::NoStore,
                None,
                "pragma: no-cache; cache-control: no-cache",
            ),
            (
                FetchCacheMode::NoStore,
                Some(("cache-control", "max-age=9")),
                "cache-control: max-age=9; pragma: no-cache",
            ),
            (
                FetchCacheMode::Reload,
                Some(("pragma", "x")),
                "pragma: x; cache-control: no-cache",
            ),
            (FetchCacheMode::NoCache, None, "cache-control: max-age=0"),
            (
                FetchCacheMode::NoCache,
                Some(("cache-control", "max-age=9")),
                "cache-control: max-age=9",
            ),
            (
                FetchCacheMode::ForceCache,
                Some(("if-range", "x")),
                "if-range: x",
            ),
            (FetchCacheMode::OnlyIfCached, None, ""),
        ] {
            assert_eq!(
                sent(policy(cache), own.as_slice(), &["http://a.test/"]),
                [expected],
                "{cache:?}"
            );
        }
    }

    #[test]
    fn bad_ports_are_sorted_and_a_default_port_is_none_of_them() {
        assert!(BAD_PORTS.is_sorted());
        for (url, bad) in [
            ("http://a.test/", false),
            ("https://a.test/", false),
            ("http://a.test:8080/", false),
            ("http://a.test:6000/", true),
            ("https://a.test:10080/", true),
        ] {
            assert_eq!(bad_port(&Url::parse(url).unwrap()), bad, "{url}");
        }
    }
}
