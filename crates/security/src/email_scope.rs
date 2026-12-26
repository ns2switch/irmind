use crate::{MandatoryGuard, structured_v2};
use irmind_app::{
    AppError, ContentGuard, GuardRecordSchema, Screened, case_email::CaseEmailPseudonyms,
};
use std::ops::Range;

pub(super) struct Scope<'a> {
    pub(super) guard: &'a MandatoryGuard,
    pub(super) tags: Option<CaseEmailPseudonyms>,
    pub(super) aws_keys: Option<irmind_app::case_aws_key::CaseAwsKeyPseudonyms>,
}

impl ContentGuard for Scope<'_> {
    fn fingerprint(&self) -> String {
        self.guard.fingerprint()
    }
    fn native_index_identity(&self) -> Option<String> {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(self.guard.native_index_identity()?);
        hash.update(b"\0case-evidence\0");
        if let Some(marker) = self
            .tags
            .as_ref()
            .and_then(|tags| tags.marker("index-policy@example.invalid"))
        {
            hash.update(marker);
        }
        hash.update([0]);
        if let Some(marker) = self
            .aws_keys
            .as_ref()
            .and_then(|keys| keys.marker("AKIA0000000000000000"))
        {
            hash.update(marker);
        }
        Some(irmind_app::hex(&hash.finalize()))
    }

    fn self_test(&self) -> Result<(), AppError> {
        self.guard.self_test()
    }
    fn screen(&self, input: &str) -> Result<Screened, AppError> {
        self.guard.screen(input)
    }
    fn protect_cloudtrail_prompt<'a>(&self, input: &'a str) -> std::borrow::Cow<'a, str> {
        self.guard
            .aws_access_key
            .replace_all(input, |capture: &regex::Captures<'_>| {
                self.aws_keys
                    .as_ref()
                    .and_then(|keys| keys.marker(&capture[0]))
                    .unwrap_or_else(|| "[AWS_ACCESS_KEY_REDACTED]".into())
            })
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
        let aws_marker = |identifier: &str| self.aws_keys.as_ref()?.marker(identifier);
        Ok(structured_v2::screen_case(
            self.guard,
            input,
            schema,
            &|address| self.tags.as_ref()?.marker(address),
            self.aws_keys
                .as_ref()
                .map(|_| &aws_marker as &dyn Fn(&str) -> Option<String>),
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
    fn cloudtrail_issued_requested_and_used_keys_share_the_case_selector() {
        let guard = MandatoryGuard::new().unwrap();
        let credential = "ASIA0000000000000000";
        let alias = "[AWSKEY_V1_0123456789abcdef0123456789abcdef]";
        let events = [
            (
                json!({"eventName":"AssumeRole","responseElements":{"credentials":{"accessKeyId":credential}}}),
                "/responseElements/credentials/accessKeyId",
            ),
            (
                json!({"eventName":"GetAccessKeyLastUsed","requestParameters":{"accessKeyId":credential}}),
                "/requestParameters/accessKeyId",
            ),
            (
                json!({"eventName":"GetCallerIdentity","userIdentity":{"accessKeyId":credential}}),
                "/userIdentity/accessKeyId",
            ),
        ];
        for (event, pointer) in events {
            let result = structured_v2::screen_case(
                &guard,
                &event.to_string(),
                GuardRecordSchema::CloudTrail,
                &|_| None,
                Some(&|value| (value == credential).then(|| alias.to_owned())),
            );
            assert!(!result.text.contains(credential));
            let (body, _) = result.text.split_once("\nContentGuard: ").unwrap();
            let rendered: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(
                rendered
                    .pointer(pointer)
                    .and_then(serde_json::Value::as_str),
                Some(alias)
            );
        }
    }

    #[test]
    fn cloudtrail_principal_id_only_exempts_phone_detection_for_valid_ids() {
        let guard = MandatoryGuard::new().unwrap();
        let screen = |principal: &str, agent: &str, schema| {
            structured_v2::screen_case(
                &guard,
                &json!({"userIdentity":{"principalId":principal},"userAgent":agent}).to_string(),
                schema,
                &|_| None,
                None,
            )
        };
        let schema = GuardRecordSchema::CloudTrail;
        let phone = "+1 202 555 0146";
        for id in ["111122223333", "AROAEXAMPLE0000000000:111122223333"] {
            let result = screen(id, phone, schema);
            assert!(result.text.contains(id));
            assert!(!result.text.contains(phone));
        }
        let invalid = "111122223333  ";
        assert!(!screen(invalid, "", schema).text.contains("111122223333"));
        assert!(
            !screen("111122223333", "", GuardRecordSchema::Generic)
                .text
                .contains("111122223333")
        );
        let hostile = "AROAEXAMPLE0000000000:analyst@example.invalid";
        assert!(
            !screen(hostile, "", schema)
                .text
                .contains("analyst@example.invalid")
        );
    }

    #[test]
    fn cloudtrail_material_never_mints_an_alias_from_an_untrusted_literal() {
        let guard = MandatoryGuard::new().unwrap();
        let credential = "AKIAX7C6Q4NWZB2V6J5K";
        let alias = "[AWSKEY_V1_0123456789abcdef0123456789abcdef]";
        let evaluate = |payload: serde_json::Value, schema| {
            structured_v2::screen_case(
                &guard,
                &payload.to_string(),
                schema,
                &|_| None,
                Some(&|value| (value == credential).then(|| alias.to_owned())),
            )
        };
        let approved = json!({
            "source": {"userIdentity":{"accessKeyId":credential}, "userAgent":alias}
        });
        let result = evaluate(approved.clone(), GuardRecordSchema::CloudTrail);
        assert!(!result.text.contains(credential));
        let body = result.text.split_once("\nContentGuard: ").unwrap().0;
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["source"]["userIdentity"]["accessKeyId"], alias);
        assert_ne!(json["source"]["userAgent"], alias);
        let generic = evaluate(
            json!({"userIdentity":{"accessKeyId":credential}}),
            GuardRecordSchema::Generic,
        );
        assert!(!generic.text.contains(alias));
        assert!(!generic.text.contains(credential));
        let improper = evaluate(
            json!({"userIdentity":{"accessKeyId":format!("prefix {credential}")}}),
            GuardRecordSchema::CloudTrail,
        );
        assert!(!improper.text.contains(alias));
        assert!(!improper.text.contains(credential));
    }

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
                None,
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
            None,
        );
        assert!(!no_key.text.contains("[EMAIL_V1_"));
        assert!(!no_key.text.contains("analyst@example.invalid"));
    }
}
