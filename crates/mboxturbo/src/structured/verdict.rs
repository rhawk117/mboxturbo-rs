use mboxturbo_headers::{
    AuthMethod, AuthenticationResults, Issue, ResInfo, TrustSet, TrustStatus,
    parse_authentication_results, parse_received_hops,
};

pub(crate) const AUTHENTICATION_RESULTS: &str = "authentication-results";

pub(crate) const RECEIVED: &str = "received";

pub(crate) struct DecidedResults<'mail> {
    issues: Vec<Issue>,
    results: AuthenticationResults<'mail>,
    status: TrustStatus,
}

impl<'mail> DecidedResults<'mail> {
    pub(crate) fn issues(&self) -> &[Issue] {
        &self.issues
    }

    pub(crate) const fn results(&self) -> &AuthenticationResults<'mail> {
        &self.results
    }

    pub(crate) const fn status(&self) -> TrustStatus {
        self.status
    }
}

enum IdlessTrust {
    Header,
    InsideBoundary(Option<usize>),
}

impl IdlessTrust {
    fn decide(&self, results: &AuthenticationResults<'_>, position: usize) -> TrustStatus {
        match self {
            Self::InsideBoundary(boundary) if results.authserv_id().is_empty() => {
                if boundary.is_some_and(|external| position < external) {
                    TrustStatus::Trusted
                } else {
                    TrustStatus::Untrusted
                }
            },
            Self::InsideBoundary(_) | Self::Header => results.trust(),
        }
    }

    fn new(trust: Option<&TrustSet>, received: &[(usize, &[u8])]) -> Self {
        match trust {
            Some(set) if set.trusts_idless_inside() => {
                Self::InsideBoundary(first_external_position(received, set))
            },
            _ => Self::Header,
        }
    }
}

pub(crate) fn decide_results<'bytes>(
    headers: impl IntoIterator<Item = (&'bytes [u8], &'bytes [u8])>,
    trust: Option<&TrustSet>,
) -> Vec<DecidedResults<'bytes>> {
    let mut received = Vec::new();
    let mut parsed = Vec::new();
    for (position, (name, value)) in headers.into_iter().enumerate() {
        if name.eq_ignore_ascii_case(AUTHENTICATION_RESULTS.as_bytes()) {
            let (results, issues) = parse_authentication_results(value, trust).into_parts();
            parsed.push((position, results, issues));
            continue;
        }
        if name.eq_ignore_ascii_case(RECEIVED.as_bytes()) {
            received.push((position, value));
        }
    }
    let any_idless = parsed
        .iter()
        .any(|(_, results, _)| results.authserv_id().is_empty());
    let idless = if any_idless {
        IdlessTrust::new(trust, &received)
    } else {
        IdlessTrust::Header
    };
    parsed
        .into_iter()
        .map(|(position, results, issues)| DecidedResults {
            status: idless.decide(&results, position),
            issues,
            results,
        })
        .collect()
}

fn first_external_position(received: &[(usize, &[u8])], trust: &TrustSet) -> Option<usize> {
    let values: Vec<&[u8]> = received.iter().map(|&(_, value)| value).collect();
    // The hop issues are not lost: they surface through the `received_hops` column.
    let (chain, _issues) = parse_received_hops(&values, Some(trust)).into_parts();
    let hop = chain.hops().get(chain.first_external()?)?;
    received
        .get(hop.header_index())
        .map(|&(position, _)| position)
}

pub(crate) fn trusted_entry<'decided, 'mail>(
    decided: &'decided [DecidedResults<'mail>],
    method: &AuthMethod<'_>,
) -> Option<&'decided ResInfo<'mail>> {
    decided
        .iter()
        .filter(|header| header.status() == TrustStatus::Trusted)
        .find_map(|header| {
            header
                .results()
                .entries()
                .iter()
                .find(|entry| entry.method() == method)
        })
}

pub(crate) fn verdict_is(
    decided: &[DecidedResults<'_>],
    method: &AuthMethod<'_>,
    word: &str,
) -> bool {
    trusted_entry(decided, method).is_some_and(|entry| entry.result().name() == word)
}
