//! PII (Personally Identifiable Information) detection.
//!
//! Detects and optionally redacts sensitive data like emails, SSNs, phone numbers, and credit cards.

use regex::Regex;

/// Types of PII that can be detected
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PiiType {
    Email,
    Ssn,
    PhoneNumber,
    CreditCard,
    IpAddress,
}

impl PiiType {
    /// Get the display name for this PII type
    pub fn as_str(&self) -> &'static str {
        match self {
            PiiType::Email => "email",
            PiiType::Ssn => "ssn",
            PiiType::PhoneNumber => "phone",
            PiiType::CreditCard => "credit-card",
            PiiType::IpAddress => "ip-address",
        }
    }

    /// The label at the start of a length-preserving mask
    /// ([`PiiDetector::mask_json_values`]).
    pub fn mask_label(&self) -> &'static str {
        match self {
            PiiType::Email => "[EMAIL]",
            PiiType::Ssn => "[SSN]",
            PiiType::PhoneNumber => "[PHONE]",
            PiiType::CreditCard => "[CARD]",
            PiiType::IpAddress => "[IP]",
        }
    }

    /// Get the redaction placeholder for this PII type
    pub fn redaction(&self) -> &'static str {
        match self {
            PiiType::Email => "[EMAIL REDACTED]",
            PiiType::Ssn => "[SSN REDACTED]",
            PiiType::PhoneNumber => "[PHONE REDACTED]",
            PiiType::CreditCard => "[CARD REDACTED]",
            PiiType::IpAddress => "[IP REDACTED]",
        }
    }
}

/// A match of PII in text
#[derive(Debug, Clone)]
pub struct PiiMatch {
    pub pii_type: PiiType,
    pub start: usize,
    pub end: usize,
    pub matched: String,
}

/// Detector for personally identifiable information
pub struct PiiDetector {
    email_regex: Regex,
    ssn_regex: Regex,
    phone_regex: Regex,
    credit_card_regex: Regex,
    ip_regex: Regex,
}

impl Default for PiiDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl PiiDetector {
    /// Create a new PII detector
    pub fn new() -> Self {
        Self {
            email_regex: Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
                .expect("Invalid email regex"),
            ssn_regex: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("Invalid SSN regex"),
            phone_regex: Regex::new(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")
                .expect("Invalid phone regex"),
            credit_card_regex: Regex::new(r"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b")
                .expect("Invalid credit card regex"),
            ip_regex: Regex::new(
                r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
            )
            .expect("Invalid IP regex"),
        }
    }

    /// Detect all PII in text
    pub fn detect(&self, text: &str) -> Vec<PiiMatch> {
        let mut matches = Vec::new();

        // Detect emails
        for m in self.email_regex.find_iter(text) {
            matches.push(PiiMatch {
                pii_type: PiiType::Email,
                start: m.start(),
                end: m.end(),
                matched: m.as_str().to_string(),
            });
        }

        // Detect SSNs
        for m in self.ssn_regex.find_iter(text) {
            matches.push(PiiMatch {
                pii_type: PiiType::Ssn,
                start: m.start(),
                end: m.end(),
                matched: m.as_str().to_string(),
            });
        }

        // Detect phone numbers
        for m in self.phone_regex.find_iter(text) {
            matches.push(PiiMatch {
                pii_type: PiiType::PhoneNumber,
                start: m.start(),
                end: m.end(),
                matched: m.as_str().to_string(),
            });
        }

        // Detect credit cards
        for m in self.credit_card_regex.find_iter(text) {
            // Basic Luhn check would be nice here but skip for simplicity
            matches.push(PiiMatch {
                pii_type: PiiType::CreditCard,
                start: m.start(),
                end: m.end(),
                matched: m.as_str().to_string(),
            });
        }

        // Detect IP addresses (skip common private ranges for less noise)
        for m in self.ip_regex.find_iter(text) {
            let ip = m.as_str();
            // Skip localhost and common private ranges
            if !ip.starts_with("127.")
                && !ip.starts_with("10.")
                && !ip.starts_with("192.168.")
                && !ip.starts_with("0.")
            {
                matches.push(PiiMatch {
                    pii_type: PiiType::IpAddress,
                    start: m.start(),
                    end: m.end(),
                    matched: ip.to_string(),
                });
            }
        }

        // Sort by position
        matches.sort_by_key(|m| m.start);
        matches
    }

    /// Check if text contains any PII
    pub fn has_pii(&self, text: &str) -> bool {
        self.email_regex.is_match(text)
            || self.ssn_regex.is_match(text)
            || self.phone_regex.is_match(text)
            || self.credit_card_regex.is_match(text)
    }

    /// Redact all PII in text
    pub fn redact(&self, text: &str) -> String {
        let matches = self.detect(text);
        if matches.is_empty() {
            return text.to_string();
        }

        let mut result = String::with_capacity(text.len());
        let mut last_end = 0;

        for m in matches {
            result.push_str(&text[last_end..m.start]);
            result.push_str(m.pii_type.redaction());
            last_end = m.end;
        }

        result.push_str(&text[last_end..]);
        result
    }

    /// Mask the PII in the string values of a JSON document, keeping its
    /// length and structure.
    ///
    /// Each match inside a string value (object keys are left alone) is
    /// overwritten in place with a mask of the same byte length: the type's
    /// label (`[EMAIL]`, `[SSN]`, ...) padded with `*`, or only `*` when the
    /// match is shorter than the label. The masks are ASCII letters,
    /// brackets and `*`, so the document stays valid JSON and keeps its byte
    /// length, which the proxy needs to forward it under the request's
    /// `Content-Length`. Matches are found in the raw text of each string,
    /// so PII written with JSON escapes (`\u0040`) is not seen here; the
    /// caller checks the result for remaining PII.
    ///
    /// Returns the masked document and the types masked, or `None` when
    /// there was nothing to mask.
    pub fn mask_json_values(&self, raw: &str) -> Option<(String, Vec<PiiType>)> {
        let bytes = raw.as_bytes();
        let mut ranges: Vec<(usize, usize, PiiType)> = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'"' {
                i += 1;
                continue;
            }
            // A string literal: find its closing quote, skipping escapes.
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'"' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            let end = end.min(bytes.len());
            let mut next = end + 1;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            let is_key = bytes.get(next) == Some(&b':');
            if !is_key && start <= end {
                for m in self.detect(&raw[start..end]) {
                    let (mut s, e) = (start + m.start, start + m.end);
                    // Never write over the character an escape introduces.
                    while s < e && escaped(bytes, start, s) {
                        s += 1;
                    }
                    if s < e {
                        ranges.push((s, e, m.pii_type));
                    }
                }
            }
            i = end + 1;
        }
        if ranges.is_empty() {
            return None;
        }
        // Overlapping matches of different types are masked as one span,
        // under the type of the first.
        ranges.sort_by_key(|r| (r.0, std::cmp::Reverse(r.1)));
        let mut merged: Vec<(usize, usize, PiiType)> = Vec::new();
        for r in ranges {
            match merged.last_mut() {
                Some(last) if r.0 < last.1 => last.1 = last.1.max(r.1),
                _ => merged.push(r),
            }
        }
        let mut out = bytes.to_vec();
        let mut types = Vec::new();
        for (s, e, pii_type) in merged {
            let label = pii_type.mask_label().as_bytes();
            let len = e - s;
            for (k, byte) in out[s..e].iter_mut().enumerate() {
                *byte = if len >= label.len() && k < label.len() {
                    label[k]
                } else {
                    b'*'
                };
            }
            types.push(pii_type);
        }
        types.sort_by_key(|t| *t as u8);
        types.dedup();
        // Only ASCII bytes inside ASCII-delimited spans were replaced, at
        // character boundaries, so the result is still UTF-8.
        String::from_utf8(out).ok().map(|masked| (masked, types))
    }

    /// Get unique PII types found in text
    pub fn detect_types(&self, text: &str) -> Vec<PiiType> {
        let matches = self.detect(text);
        let mut types: Vec<PiiType> = matches.into_iter().map(|m| m.pii_type).collect();
        types.sort_by_key(|t| *t as u8);
        types.dedup();
        types
    }
}

/// Whether the byte at `pos` is the character an escape introduces: it
/// follows an odd run of backslashes inside the string that starts at
/// `start`, or sits in the four hex digits of a `\\u` escape.
fn escaped(bytes: &[u8], start: usize, pos: usize) -> bool {
    let mut backslashes = 0;
    let mut k = pos;
    while k > start && bytes[k - 1] == b'\\' {
        backslashes += 1;
        k -= 1;
    }
    if backslashes % 2 == 1 {
        return true;
    }
    // Within `\uXXXX`: a `u` up to four bytes back, behind an odd run.
    (1..=4).any(|back| {
        pos > start + back
            && bytes[pos - back] == b'u'
            && {
                let mut n = 0;
                let mut k = pos - back;
                while k > start && bytes[k - 1] == b'\\' {
                    n += 1;
                    k -= 1;
                }
                n % 2 == 1
            }
            && bytes[pos - back + 1..=pos]
                .iter()
                .all(u8::is_ascii_hexdigit)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detects_email() {
        let detector = PiiDetector::new();
        let matches = detector.detect("Contact me at john@example.com please");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pii_type, PiiType::Email);
        assert_eq!(matches[0].matched, "john@example.com");
    }

    #[test]
    fn test_detects_ssn() {
        let detector = PiiDetector::new();
        let matches = detector.detect("My SSN is 123-45-6789");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pii_type, PiiType::Ssn);
    }

    #[test]
    fn test_detects_phone() {
        let detector = PiiDetector::new();
        let matches = detector.detect("Call me at 555-123-4567");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pii_type, PiiType::PhoneNumber);
    }

    #[test]
    fn test_detects_credit_card() {
        let detector = PiiDetector::new();
        let matches = detector.detect("Card: 4111-1111-1111-1111");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pii_type, PiiType::CreditCard);
    }

    #[test]
    fn test_redacts_pii() {
        let detector = PiiDetector::new();
        let redacted = detector.redact("Email: john@example.com, SSN: 123-45-6789");
        assert!(redacted.contains("[EMAIL REDACTED]"));
        assert!(redacted.contains("[SSN REDACTED]"));
        assert!(!redacted.contains("john@example.com"));
        assert!(!redacted.contains("123-45-6789"));
    }

    #[test]
    fn test_no_pii() {
        let detector = PiiDetector::new();
        let matches = detector.detect("Hello, how are you today?");
        assert!(matches.is_empty());
    }

    #[test]
    fn masks_keep_the_length_and_the_structure() {
        let detector = PiiDetector::new();
        let body = r#"{"messages":[{"role":"user","content":"mail john@example.com, ssn 123-45-6789"}],"user":"jane@example.org"}"#;
        let (masked, types) = detector.mask_json_values(body).unwrap();
        assert_eq!(masked.len(), body.len());
        assert!(!masked.contains("john@example.com") && !masked.contains("jane@example.org"));
        assert!(masked.contains("[EMAIL]*********"));
        assert!(masked.contains("[SSN]******"));
        assert_eq!(types, vec![PiiType::Email, PiiType::Ssn]);
        let value: serde_json::Value = serde_json::from_str(&masked).unwrap();
        assert_eq!(value["messages"][0]["role"], "user");
    }

    #[test]
    fn keys_and_clean_bodies_are_left_alone() {
        let detector = PiiDetector::new();
        assert!(detector
            .mask_json_values(r#"{"john@example.com":"hello"}"#)
            .is_none());
        assert!(detector
            .mask_json_values(r#"{"messages":[{"role":"user","content":"hi"}]}"#)
            .is_none());
    }

    #[test]
    fn a_short_match_is_masked_without_a_label() {
        let detector = PiiDetector::new();
        let (masked, _) = detector.mask_json_values(r#"["a@b.co"]"#).unwrap();
        assert_eq!(masked, r#"["******"]"#);
    }

    #[test]
    fn masks_never_write_over_an_escape() {
        let detector = PiiDetector::new();
        // `\u0041` introduces `A`: the match may not start inside it.
        let body = r#"["\u0041bc@example.com","line\njohn@example.com"]"#;
        let (masked, _) = detector.mask_json_values(body).unwrap();
        assert_eq!(masked.len(), body.len());
        let value: serde_json::Value = serde_json::from_str(&masked).unwrap();
        assert!(!value[1].as_str().unwrap().contains("john@example.com"));
        assert!(value[0].as_str().unwrap().starts_with('A'));
    }
}
