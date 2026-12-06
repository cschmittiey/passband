//! Published metadata only: no DOM scripting, login, unofficial APIs, or
//! embedding remote HTML. The base is the fetched document, not its <base>.
use std::collections::BTreeMap;

use scraper::{Html, Selector};
use serde::Deserialize;
use time::{Date, Month, OffsetDateTime, format_description::well_known::Rfc3339};

use crate::registry::Site;
use crate::target::checked_host;
use crate::{HandlerError, HttpFetcher, HttpResponse, MediaKind, UnfurlCard, UnfurledMedia, Url};

const MAX_MEDIA: usize = 8;
// Only head metadata is consumed. Give DOM construction a much smaller
// independent input ceiling than the network response body.
const MAX_HTML_HEAD_BYTES: usize = 32 * 1024;

pub(crate) fn unfurl(
    url: &Url,
    net: &dyn HttpFetcher,
    identify: impl FnOnce(&Url) -> (Site, Option<String>),
) -> Result<UnfurlCard, HandlerError> {
    let page = net.get(url)?;
    let (site, account) = identify(&page.final_url);
    if !accepts(&page, &["text/html", "application/xhtml+xml"]) {
        return Err(HandlerError::UnsupportedDocument);
    }
    let text = String::from_utf8_lossy(&page.body[..page.body.len().min(MAX_HTML_HEAD_BYTES)]);
    let html = Html::parse_document(&text);
    let selector =
        Selector::parse("head meta, head link, head title").expect("static metadata selector");
    let mut m = Metadata::default();
    for node in html.select(&selector) {
        let element = node.value();
        let attr = |name| element.attr(name);
        match element.name() {
            "meta" => {
                if let (Some(key), Some(value)) =
                    (attr("property").or_else(|| attr("name")), attr("content"))
                {
                    m.meta(key, value);
                }
            },
            "link" => {
                let rel = attr("rel").unwrap_or_default();
                if rel
                    .split_ascii_whitespace()
                    .any(|value| value.eq_ignore_ascii_case("canonical"))
                {
                    m.canonical = m.canonical.or_else(|| attr("href"));
                }
                if rel
                    .split_ascii_whitespace()
                    .any(|value| value.eq_ignore_ascii_case("alternate"))
                    && attr("type")
                        .is_some_and(|value| value.eq_ignore_ascii_case("application/json+oembed"))
                    && m.oembed.is_none()
                {
                    m.oembed = attr("href").and_then(|value| safe_url(&page.final_url, value));
                }
            },
            "title" if m.title.is_none() => {
                m.title = Some(node.text().collect::<String>());
            },
            _ => {},
        }
    }
    let base = &page.final_url;
    let mut card = m.card(base, site, account);
    if let Some(endpoint) = m.oembed.filter(|_| {
        card.title.is_none()
            || card.author_name.is_none()
            || card.body_excerpt.is_none()
            || card.media.is_empty()
    }) {
        // Optional enrichment. A refusal (including a guarded target) is not
        // retried or handed to a different transport; usable OG can stand alone.
        match fetch_oembed(net, &endpoint, &mut card, site) {
            Err(err) if !has_preview(&card) => return Err(err),
            _ => {},
        }
    }
    if !has_preview(&card) {
        return Err(HandlerError::NoPreview);
    }
    Ok(card)
}

fn has_preview(card: &UnfurlCard) -> bool {
    card.title.is_some() || card.body_excerpt.is_some() || !card.media.is_empty()
}

fn accepts(response: &HttpResponse, types: &[&str]) -> bool {
    response
        .content_type
        .as_deref()
        .map(|value| value.split(';').next().unwrap_or_default().trim())
        .is_none_or(|mime| types.iter().any(|kind| mime.eq_ignore_ascii_case(kind)))
}

fn clean(text: &str, max: usize) -> Option<String> {
    let text: String = text
        .split_whitespace()
        .flat_map(|word| word.chars().chain(std::iter::once(' ')))
        .filter(|ch| !ch.is_control())
        .take(max)
        .collect();
    (!text.trim_end().is_empty()).then(|| text.trim_end().to_owned())
}

fn safe_url(base: &Url, value: &str) -> Option<Url> {
    if value.trim().is_empty() || value.len() > 8192 {
        return None;
    }
    let mut url = base.join(value).ok()?;
    checked_host(&url).ok()?;
    url.set_fragment(None);
    Some(url)
}

fn timestamp(value: &str) -> Option<i64> {
    let time = OffsetDateTime::parse(value, &Rfc3339).ok().or_else(|| {
        // arXiv publishes a date without a time; represent it at UTC midnight.
        let value = value.replace('/', "-");
        let (year, rest) = value.split_once('-')?;
        let (month, day) = rest.split_once('-')?;
        Date::from_calendar_date(
            year.parse().ok()?,
            Month::try_from(month.parse::<u8>().ok()?).ok()?,
            day.parse().ok()?,
        )
        .ok()
        .map(|date| date.midnight().assume_utc())
    })?;
    i64::try_from(time.unix_timestamp_nanos().div_euclid(1_000_000)).ok()
}

#[derive(Default)]
struct Metadata<'a> {
    fields: BTreeMap<String, &'a str>,
    media: Vec<RawMedia<'a>>,
    active_kind: Option<MediaKind>,
    canonical: Option<&'a str>,
    oembed: Option<Url>,
    title: Option<String>,
}

impl<'a> Metadata<'a> {
    fn meta(&mut self, key: &str, value: &'a str) {
        if key.len() > 64 || value.trim().is_empty() {
            return;
        }
        let key = key.to_ascii_lowercase();
        if let Some(suffix) = key.strip_prefix("og:") {
            let (root, attr) = suffix.split_once(':').unwrap_or((suffix, ""));
            let kind = match root {
                "image" => Some(MediaKind::Image),
                "video" => Some(MediaKind::Video),
                "audio" => Some(MediaKind::Audio),
                _ => None,
            };
            if let Some(kind) = kind {
                if matches!(attr, "" | "url") {
                    self.active_kind = (self.media.len() < MAX_MEDIA).then_some(kind);
                    if self.active_kind.is_some() {
                        self.media.push(RawMedia {
                            kind,
                            url: value,
                            secure_url: None,
                            mime: None,
                            width: None,
                            height: None,
                        });
                    }
                } else if let Some(media) = self
                    .media
                    .last_mut()
                    .filter(|_| self.active_kind == Some(kind))
                {
                    match attr {
                        "secure_url" => media.secure_url = media.secure_url.or(Some(value)),
                        "type" => media.mime = media.mime.or(Some(value)),
                        "width" => media.width = media.width.or_else(|| dimension(value)),
                        "height" => media.height = media.height.or_else(|| dimension(value)),
                        _ => {},
                    }
                }
                return;
            }
        }
        // Store only fields consumers recognize, not arbitrary publisher keys.
        if matches!(
            key.as_str(),
            "og:url"
                | "og:site_name"
                | "og:title"
                | "og:description"
                | "twitter:title"
                | "twitter:description"
                | "twitter:image"
                | "twitter:image:src"
                | "description"
                | "author"
                | "twitter:creator"
                | "article:published_time"
                | "citation_title"
                | "citation_author"
                | "citation_date"
                | "citation_publication_date"
        ) {
            self.fields.entry(key).or_insert(value.trim());
        }
    }

    fn get(&self, keys: &[&str]) -> Option<&'a str> {
        keys.iter().find_map(|&key| self.fields.get(key).copied())
    }

    fn card(&self, base: &Url, site: Site, account: Option<String>) -> UnfurlCard {
        let canonical_url = [self.get(&["og:url"]), self.canonical]
            .into_iter()
            .flatten()
            .filter_map(|raw| safe_url(base, raw))
            .find(|url| url.origin() == base.origin())
            .unwrap_or_else(|| base.clone());
        let (provider, interactive_kind) = match site {
            Site::Generic => (None, None),
            Site::X => (Some("X"), None),
            Site::Instagram => (Some("Instagram"), None),
            Site::Bluesky => (Some("Bluesky"), None),
            Site::GitHub => (Some("GitHub"), Some("pr_status")),
            Site::Arxiv => (Some("arXiv"), Some("arxiv_paper")),
        };
        let mut media: Vec<UnfurledMedia> = Vec::new();
        for item in self.media.iter().filter_map(|raw| raw.normalize(base)) {
            if let Some(entry) = media.iter_mut().find(|entry| entry.url == item.url) {
                // `og:image:url` is an alias for `og:image`. Publishers can
                // send both before dimensions; merge the metadata after URL
                // normalization instead of dropping the structured fields.
                if entry.kind == item.kind {
                    entry.mime = entry.mime.take().or(item.mime);
                    entry.width = entry.width.or(item.width);
                    entry.height = entry.height.or(item.height);
                }
            } else {
                media.push(item);
            }
        }
        if let Some(url) = self
            .get(&["twitter:image", "twitter:image:src"])
            .filter(|_| {
                !media.iter().any(|item| item.kind == MediaKind::Image) && media.len() < MAX_MEDIA
            })
            .and_then(|url| safe_url(base, url))
        {
            media.push(image(url, None, None));
        }
        let title = match site {
            Site::Arxiv => self.get(&["citation_title", "og:title", "twitter:title"]),
            _ => self.get(&["og:title", "twitter:title"]),
        }
        .or(self.title.as_deref());
        let author = match site {
            Site::Arxiv => self.get(&["citation_author", "author"]),
            _ => self.get(&["author"]),
        };
        let date = match site {
            Site::Arxiv => self.get(&[
                "citation_publication_date",
                "citation_date",
                "article:published_time",
            ]),
            _ => self.get(&["article:published_time"]),
        };
        let author_handle = match site {
            // A DID is an identifier, not a handle. Don't display it as one.
            Site::Bluesky => account
                .filter(|value| value.contains('.') && !value.contains(':'))
                .and_then(|value| handle(&value)),
            Site::X => account.as_deref().and_then(handle),
            Site::Instagram | Site::Generic => self.get(&["twitter:creator"]).and_then(handle),
            _ => None,
        };
        UnfurlCard {
            canonical_url: canonical_url.to_string(),
            provider: provider
                .map(str::to_owned)
                .or_else(|| {
                    self.get(&["og:site_name"])
                        .and_then(|text| clean(text, 100))
                })
                .unwrap_or_else(|| base.host_str().unwrap_or_default().to_owned()),
            author_name: author.and_then(|text| clean(text, 120)),
            author_handle,
            title: title.and_then(|text| clean(text, 300)),
            body_excerpt: self
                .get(&["og:description", "twitter:description", "description"])
                .and_then(|text| clean(text, 600)),
            media,
            published_at_ms: date.and_then(timestamp),
            interactive_kind: interactive_kind.map(str::to_owned),
        }
    }
}

fn handle(text: &str) -> Option<String> {
    let text = text.trim().trim_start_matches('@');
    (!text.is_empty()
        && text.len() <= 253
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)))
    .then(|| text.to_owned())
}

fn dimension(text: &str) -> Option<u32> {
    text.trim()
        .parse()
        .ok()
        .filter(|value| (1..=100_000).contains(value))
}

struct RawMedia<'a> {
    kind: MediaKind,
    url: &'a str,
    secure_url: Option<&'a str>,
    mime: Option<&'a str>,
    width: Option<u32>,
    height: Option<u32>,
}

impl RawMedia<'_> {
    fn normalize(&self, base: &Url) -> Option<UnfurledMedia> {
        let mime = self.mime.map(|value| value.trim().to_ascii_lowercase());
        let prefix = match self.kind {
            MediaKind::Image => "image/",
            MediaKind::Video => "video/",
            MediaKind::Audio => "audio/",
        };
        // Video/audio URLs can point at web players. Require an explicit
        // matching MIME hint and never return embedded HTML or iframe URLs.
        match mime.as_ref() {
            Some(value) if !value.starts_with(prefix) || value.len() > 100 => return None,
            None if self.kind != MediaKind::Image => return None,
            _ => {},
        }
        let url = self
            .secure_url
            .and_then(|url| safe_url(base, url))
            .or_else(|| safe_url(base, self.url))?;
        Some(UnfurledMedia {
            url: url.into(),
            kind: self.kind,
            mime,
            width: self.width,
            height: self.height,
            thumbhash: None,
        })
    }
}

fn image(url: Url, width: Option<u32>, height: Option<u32>) -> UnfurledMedia {
    UnfurledMedia {
        url: url.into(),
        kind: MediaKind::Image,
        mime: None,
        width,
        height,
        thumbhash: None,
    }
}

#[derive(Deserialize)]
struct Oembed {
    #[serde(rename = "type")]
    kind: OembedKind,
    title: Option<String>,
    author_name: Option<String>,
    provider_name: Option<String>,
    url: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    thumbnail_url: Option<String>,
    thumbnail_width: Option<u32>,
    thumbnail_height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum OembedKind {
    Photo,
    Video,
    Rich,
    Link,
}

fn fetch_oembed(
    net: &dyn HttpFetcher,
    endpoint: &Url,
    card: &mut UnfurlCard,
    site: Site,
) -> Result<(), HandlerError> {
    let response = net.get(endpoint)?;
    if !accepts(&response, &["application/json", "application/json+oembed"]) {
        return Err(HandlerError::UnsupportedDocument);
    }
    let embed: Oembed =
        serde_json::from_slice(&response.body).map_err(|_| HandlerError::UnsupportedDocument)?;
    let base = &response.final_url;
    card.title = card
        .title
        .take()
        .or_else(|| embed.title.as_deref().and_then(|text| clean(text, 300)));
    card.author_name = card.author_name.take().or_else(|| {
        embed
            .author_name
            .as_deref()
            .and_then(|text| clean(text, 120))
    });
    let canonical_host = Url::parse(&card.canonical_url).ok();
    if let Some(provider) = embed
        .provider_name
        .as_deref()
        .filter(|_| {
            matches!(site, Site::Generic)
                && canonical_host.as_ref().and_then(Url::host_str) == Some(card.provider.as_str())
        })
        .and_then(|text| clean(text, 100))
    {
        card.provider = provider;
    }
    let bounded = |value: Option<u32>| value.filter(|n| (1..=100_000).contains(n));
    let photo = if matches!(embed.kind, OembedKind::Photo) {
        embed
            .url
            .as_deref()
            .and_then(|url| safe_url(base, url))
            .map(|url| image(url, bounded(embed.width), bounded(embed.height)))
    } else {
        None
    };
    let media = photo.or_else(|| {
        embed
            .thumbnail_url
            .as_deref()
            .and_then(|url| safe_url(base, url))
            .map(|url| {
                image(
                    url,
                    bounded(embed.thumbnail_width),
                    bounded(embed.thumbnail_height),
                )
            })
    });
    if let Some(media) = media.filter(|media| {
        card.media.len() < MAX_MEDIA && !card.media.iter().any(|old| old.url == media.url)
    }) {
        card.media.push(media);
    }
    Ok(())
}
