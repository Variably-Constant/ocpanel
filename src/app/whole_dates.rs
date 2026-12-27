//! Text of a page in which no line breaks inside a date.

use std::fmt;

use askama::filters::{Escaper, Html, HtmlSafe};

/// The bytes of a date: a year, a month and a day, with hyphens between.
const DATE: usize = 10;

/// The text for a page: escaped, with each date in an element whose words
/// stay on one line.
pub(super) struct WholeDates<'a>(pub(super) &'a str);

impl HtmlSafe for WholeDates<'_> {}

impl fmt::Display for WholeDates<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut rest = self.0;
        while let Some(at) = rest.as_bytes().windows(DATE).position(is_date) {
            let (before, from) = rest.split_at(at);
            let (date, after) = from.split_at(DATE);
            Html.write_escaped_str(&mut *f, before)?;
            write!(f, "<span class=\"nowrap\">{date}</span>")?;
            rest = after;
        }
        Html.write_escaped_str(f, rest)
    }
}

/// Whether the bytes, as many as a date has, are one.
fn is_date(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().all(|(at, byte)| match at {
        4 | 7 => *byte == b'-',
        _ => byte.is_ascii_digit(),
    })
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::*;

    #[derive(Template)]
    #[template(source = "<p>{{ WholeDates(text) }}</p>", ext = "html")]
    struct Line<'a> {
        text: &'a str,
    }

    #[test]
    fn a_template_writes_the_element_and_escapes_the_rest_once() {
        let line = Line {
            text: "R&D, last day 2026-12-22",
        };
        assert_eq!(
            line.render().unwrap(),
            "<p>R&#38;D, last day <span class=\"nowrap\">2026-12-22</span></p>"
        );
    }

    #[test]
    fn each_date_stays_on_one_line() {
        assert_eq!(
            WholeDates("Users: sam (ended 2026-12-22), kim (until 2027-01-31)").to_string(),
            "Users: sam (ended <span class=\"nowrap\">2026-12-22</span>), \
             kim (until <span class=\"nowrap\">2027-01-31</span>)"
        );
        assert_eq!(
            WholeDates("2026-12-22").to_string(),
            "<span class=\"nowrap\">2026-12-22</span>"
        );
    }

    #[test]
    fn text_without_a_date_stays_as_it_is() {
        for text in [
            "",
            "Users: sam; groups: staff",
            "From 10.0.0.1-10.0.0.99 to Büro, UDP 5000-5100, 2026-12",
        ] {
            assert_eq!(WholeDates(text).to_string(), text);
        }
    }

    #[test]
    fn the_text_around_a_date_is_escaped() {
        assert_eq!(
            WholeDates("<b>\"é\" & 'x' 2026-12-22</b>").to_string(),
            "&#60;b&#62;&#34;é&#34; &#38; &#39;x&#39; \
             <span class=\"nowrap\">2026-12-22</span>&#60;/b&#62;"
        );
    }
}
