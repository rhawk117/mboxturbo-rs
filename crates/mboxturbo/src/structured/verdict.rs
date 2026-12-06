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
    let boundary = trust
        .filter(|set| any_idless && set.trusts_idless_inside())
        .and_then(|set| first_external_position(&received, set));
    parsed
        .into_iter()
        .map(|(position, results, issues)| DecidedResults {
            status: decide_status(&results, position, trust, boundary),
            issues,
            results,
        })
        .collect()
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

pub(crate) fn verdict_is<'bytes>(
    headers: impl IntoIterator<Item = (&'bytes [u8], &'bytes [u8])>,
    method: &AuthMethod<'_>,
    trust: Option<&TrustSet>,
    word: &str,
) -> bool {
    let decided = decide_results(headers, trust);
    trusted_entry(&decided, method).is_some_and(|entry| entry.result().name() == word)
}

fn decide_status(
    results: &AuthenticationResults<'_>,
    position: usize,
    trust: Option<&TrustSet>,
    boundary: Option<usize>,
) -> TrustStatus {
    match trust {
        Some(set) if results.authserv_id().is_empty() && set.trusts_idless_inside() => {
            if boundary.is_some_and(|external| position < external) {
                TrustStatus::Trusted
            } else {
                TrustStatus::Untrusted
            }
        },
        _ => results.trust(),
    }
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
