//! The provider key detectors as they were before one walk served them all (#122): each reads the
//! text for its own prefixes. Tests compare the shared walk with them.

use super::*;

impl Format {
    fn find(&self, input: &[u8], hits: &mut Hits) {
        // Each prefix's next occurrence, so one that is far off is searched for once, not per hit.
        let mut next = vec![Next::Unknown; self.prefixes.len()];
        let mut at = 0;
        // Stops only once a hit was refused: the scan then fails, so no secret is left unredacted.
        while at < input.len() && !hits.overflowed() {
            let Some((start, prefix_len)) = self.next_prefix(input, at, &mut next) else { return };
            at = start.saturating_add(1);
            let glues = self.glues(input.get(start..start.saturating_add(prefix_len)).unwrap_or_default());
            let after_word = follows_word(input, start);
            if after_word && !glues {
                continue;
            }
            let body_start = start.saturating_add(prefix_len);
            let run = run_len(input, body_start, self.class, self.max_body().saturating_add(1));
            let mut end = body_start.saturating_add(run);
            let mut ok = self.body.contains(&run) && !input.get(end).is_some_and(|&b| is_word(b));
            if !ok
                && glues
                && let Some(exact) = self.exact_body()
                && run >= exact
                && glue_prefix_at(input, body_start.saturating_add(exact))
            {
                // A full body, then another key: `ghp_<36>ghp_<36>`.
                end = body_start.saturating_add(exact);
                ok = true;
            }
            if ok && after_word {
                ok = mixed(input.get(body_start..end).unwrap_or_default());
            }
            if ok {
                hits.push(start..end);
                at = end;
            } else if !self.class.has_separator() && !glues {
                // A prefix inside this run follows a word byte, so it cannot start a key either.
                at = at.max(end);
            }
        }
    }

    /// The start and length of the first prefix at or after `from`. `next` holds, per prefix, where
    /// it was last found; `from` never decreases between calls, so each prefix is searched once
    /// over the input in all.
    fn next_prefix(&self, input: &[u8], from: usize, next: &mut [Next]) -> Option<(usize, usize)> {
        let mut best: Option<(usize, usize)> = None;
        for (prefix, cached) in self.prefixes.iter().zip(next.iter_mut()) {
            let found = match *cached {
                Next::Absent => None,
                Next::At(start) if start >= from => Some(start),
                Next::At(_) | Next::Unknown => find_from(input, from, prefix),
            };
            *cached = found.map_or(Next::Absent, Next::At);
            if let Some(start) = found
                && best.is_none_or(|(b, _)| start < b)
            {
                best = Some((start, prefix.len()));
            }
        }
        best
    }
}

/// Where a prefix was last found.
#[derive(Clone, Copy)]
enum Next {
    Unknown,
    /// There is none at or after the position it was last searched from.
    Absent,
    At(usize),
}

/// The start of the first `prefix` at or after `from`.
fn find_from(input: &[u8], from: usize, prefix: &[u8]) -> Option<usize> {
    let &first = prefix.first()?;
    let mut at = from;
    while let Some(offset) = input.get(at..).and_then(|rest| rest.iter().position(|&b| b == first)) {
        let start = at.saturating_add(offset);
        if input.get(start..).is_some_and(|rest| rest.starts_with(prefix)) {
            return Some(start);
        }
        at = start.saturating_add(1);
    }
    None
}

/// A [`Format`] that searches on its own.
struct Alone(Format);

impl Detector for Alone {
    fn kind(&self) -> Kind {
        self.0.kind
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        self.0.find(input, hits);
    }
}

struct AloneJwt;

impl Detector for AloneJwt {
    fn kind(&self) -> Kind {
        Jwt.kind()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        let mut at = 0;
        while !hits.overflowed() {
            let Some(offset) = input.get(at..).and_then(|rest| find(rest, b"eyJ")) else { return };
            let start = at.saturating_add(offset);
            at = start.saturating_add(1);
            if start.checked_sub(1).and_then(|p| input.get(p)).is_some_and(|&b| is_url_safe(b)) {
                continue;
            }
            let header = run_len(input, start, Class::UrlSafe, JWT_PART_LIMIT.saturating_add(1));
            let dot1 = start.saturating_add(header);
            let ok_header = (JWT_MIN_HEADER..=JWT_PART_LIMIT).contains(&header) && input.get(dot1) == Some(&b'.');
            let payload_start = dot1.saturating_add(1);
            let payload = run_len(input, payload_start, Class::UrlSafe, JWT_PART_LIMIT.saturating_add(1));
            let dot2 = payload_start.saturating_add(payload);
            let ok_payload = (JWT_MIN_PAYLOAD..=JWT_PART_LIMIT).contains(&payload)
                && input.get(payload_start..payload_start.saturating_add(3)) == Some(b"eyJ")
                && input.get(dot2) == Some(&b'.');
            let sig_start = dot2.saturating_add(1);
            let sig = run_len(input, sig_start, Class::UrlSafe, JWT_PART_LIMIT.saturating_add(1));
            let end = sig_start.saturating_add(sig);
            if ok_header && ok_payload && (JWT_MIN_SIGNATURE..=JWT_PART_LIMIT).contains(&sig) {
                hits.push(start..end);
                at = end;
            } else {
                // Another `eyJ` inside this first part follows a url-safe byte, so skip the part.
                at = at.max(dot1);
            }
        }
    }
}

struct AlonePrivateKeyBlock;

impl Detector for AlonePrivateKeyBlock {
    fn kind(&self) -> Kind {
        PrivateKeyBlock.kind()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        let mut at = 0;
        while !hits.overflowed() {
            let Some(offset) = input.get(at..).and_then(|rest| find(rest, BEGIN)) else { return };
            let start = at.saturating_add(offset);
            at = start.saturating_add(1);
            if let Some(end) = PrivateKeyBlock::block_end(input, start) {
                hits.push(start..end);
                at = end;
            }
        }
    }
}

struct AloneGitlabPat;

impl Detector for AloneGitlabPat {
    fn kind(&self) -> Kind {
        GitlabPat.kind()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        let mut at = 0;
        while !hits.overflowed() {
            let Some(offset) = input.get(at..).and_then(|rest| find(rest, GITLAB_PREFIX)) else { return };
            let start = at.saturating_add(offset);
            at = start.saturating_add(1);
            if follows_word(input, start) {
                continue;
            }
            let body_start = start.saturating_add(GITLAB_PREFIX.len());
            let payload = run_len(input, body_start, Class::UrlSafe, GITLAB_PAYLOAD_MAX.saturating_add(1));
            let after = body_start.saturating_add(payload);
            // A dot is a non-word boundary, so a classic 20-byte token before one is still a hit. A
            // 27-300 byte payload before a dot must have a valid routable suffix to hit; a 20-byte
            // payload is never routable.
            let end = if payload == GITLAB_CLASSIC_LEN && !input.get(after).is_some_and(|&b| is_word(b)) {
                Some(after)
            } else if input.get(after) == Some(&b'.') && (GITLAB_PAYLOAD_MIN..=GITLAB_PAYLOAD_MAX).contains(&payload) {
                GitlabPat::routable_end(input, after)
            } else {
                None
            };
            if let Some(end) = end {
                hits.push(start..end);
                at = end;
            }
        }
    }
}

/// [`detectors`](super::detectors), each searching on its own.
pub(crate) fn detectors() -> Vec<Box<dyn Detector>> {
    let mut all: Vec<Box<dyn Detector>> = formats().into_iter().map(|f| Box::new(Alone(f)) as Box<dyn Detector>).collect();
    all.push(Box::new(AloneJwt));
    all.push(Box::new(AlonePrivateKeyBlock));
    all.push(Box::new(AloneGitlabPat));
    all
}
