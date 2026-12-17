use crate::{MandatoryGuard, structured_v2};
use irmind_app::{
    AppError, ContentGuard, GuardRecordSchema, Screened, case_email::CaseEmailPseudonyms,
};
use std::ops::Range;

pub(super) struct Scope<'a> {
    pub(super) guard: &'a MandatoryGuard,
    pub(super) tags: Option<CaseEmailPseudonyms>,
}

impl ContentGuard for Scope<'_> {
    fn fingerprint(&self) -> String {
        self.guard.fingerprint()
    }
    fn self_test(&self) -> Result<(), AppError> {
        self.guard.self_test()
    }
    fn screen(&self, input: &str) -> Result<Screened, AppError> {
        self.guard.screen(input)
    }
    fn screen_model_response(&self, input: &str) -> Result<Screened, AppError> {
        self.guard.screen_model_response(input)
    }
    fn screen_structured_record(&self, input: &str) -> Result<Screened, AppError> {
        self.guard.screen_structured_record(input)
    }
    fn screen_evidence_record(
        &self,
        input: &str,
        schema: GuardRecordSchema,
    ) -> Result<Screened, AppError> {
        Ok(structured_v2::screen_case(
            self.guard,
            input,
            schema,
            &|address| self.tags.as_ref()?.marker(address),
        ))
    }
}

pub(super) fn isolated_address<'a>(
    value: &'a str,
    span: Range<usize>,
    path: &str,
) -> Option<&'a str> {
    let (left, address, right) = (
        value.get(..span.start)?,
        value.get(span.clone())?,
        value.get(span.end..)?,
    );
    let delim = |c: char| c.is_ascii_whitespace() || "<>()[]{},;:=".contains(c);
    if !left.chars().next_back().is_none_or(delim) || !right.chars().next().is_none_or(delim) {
        return None;
    }
    let field = path.rsplit('.').next().unwrap_or(path).split('[').next()?;
    let assignment = left
        .trim_end()
        .strip_suffix(['=', ':'])
        .map(|before| {
            before.trim_end_matches(|c: char| c.is_ascii_whitespace() || c == '"' || c == '\'')
        })
        .and_then(|before| {
            before
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .next()
        });
    let sensitive = |name: &str| {
        let compact = name.to_ascii_lowercase().replace(['_', '-'], "");
        matches!(
            compact.as_str(),
            "apikey"
                | "token"
                | "secret"
                | "password"
                | "passphrase"
                | "secretaccesskey"
                | "clientsecret"
                | "privatekey"
                | "authorization"
                | "cookie"
                | "sessiontoken"
                | "credential"
                | "credentials"
        )
    };
    (!sensitive(field) && !assignment.is_some_and(sensitive)).then_some(address)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_isolated_email_matches_receive_case_markers() {
        let guard = MandatoryGuard::new().unwrap();
        let marker = "[EMAIL_V1_0123456789abcdef0123]";
        let evaluate = |text| {
            let input = json!({"Event":{"EventData":{"Arguments":text}}});
            structured_v2::screen_case(
                &guard,
                &input.to_string(),
                GuardRecordSchema::Evtx,
                &|address| (address == "analyst@example.invalid").then(|| marker.to_owned()),
            )
        };
        let legit = evaluate("--notify analyst@example.invalid");
        let body = legit.text.split_once("\nContentGuard: ").unwrap().0;
        assert!(body.contains(marker));
        assert!(legit.text.contains("Event.EventData.Arguments"));
        assert!(!legit.text.contains("analyst@example.invalid"));

        for input in [
            "api_key=analyst@example.invalid",
            "https://analyst@example.invalid",
            "x!analyst@example.invalid",
            "[EMAIL_V1_0123456789abcdef0123]",
        ] {
            let result = evaluate(input);
            assert!(
                !result.text.contains(marker),
                "unguarded marker in a synthetic result"
            );
            assert!(!result.text.contains("analyst@example.invalid"));
        }
        let no_key = structured_v2::screen_case(
            &guard,
            r#"{"field":"--notify analyst@example.invalid"}"#,
            GuardRecordSchema::Generic,
            &|_| None,
        );
        assert!(!no_key.text.contains("[EMAIL_V1_"));
        assert!(!no_key.text.contains("analyst@example.invalid"));
    }
}
