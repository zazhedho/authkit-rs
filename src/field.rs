#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FieldError {
    pub(crate) field: &'static str,
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

impl FieldError {
    pub(crate) fn required(field: &'static str) -> Self {
        Self::new(field, "required", format!("{field} is required"))
    }

    pub(crate) fn too_long(field: &'static str, max: usize) -> Self {
        Self::new(
            field,
            "too_long",
            format!("{field} must be at most {max} characters"),
        )
    }

    pub(crate) fn invalid_format(field: &'static str, rule: &str) -> Self {
        Self::new(field, "invalid_format", format!("{field} {rule}"))
    }

    pub(crate) fn out_of_range(field: &'static str, rule: &str) -> Self {
        Self::new(field, "out_of_range", format!("{field} {rule}"))
    }

    fn new(field: &'static str, code: &'static str, message: String) -> Self {
        Self {
            field,
            code,
            message,
        }
    }
}

pub(crate) fn normalize_email(raw: &str) -> Result<String, FieldError> {
    let email = raw.trim_matches(' ');
    let invalid_format = || FieldError::invalid_format("email", "must be a valid email address");
    if email.is_empty() {
        return Err(FieldError::required("email"));
    }
    if email.chars().count() > 254 {
        return Err(FieldError::too_long("email", 254));
    }
    if email
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(invalid_format());
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(invalid_format());
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(invalid_format());
    }

    let normalized = email.to_lowercase();
    if normalized.chars().count() > 254 {
        return Err(FieldError::too_long("email", 254));
    }
    if normalized.parse::<lettre::Address>().is_err() {
        return Err(invalid_format());
    }
    Ok(normalized)
}

pub(crate) fn normalize_name(raw: &str) -> Result<String, FieldError> {
    normalize_label("name", raw)
}

pub(crate) fn normalize_display_name(raw: &str) -> Result<String, FieldError> {
    normalize_label("display_name", raw)
}

fn normalize_label(field: &'static str, raw: &str) -> Result<String, FieldError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(FieldError::required(field));
    }
    if name.chars().count() > 100 {
        return Err(FieldError::too_long(field, 100));
    }
    if name.chars().any(char::is_control) {
        return Err(FieldError::invalid_format(
            field,
            "must not contain control characters",
        ));
    }
    Ok(name.to_owned())
}

#[cfg(test)]
mod name_tests {
    use super::normalize_name;

    #[test]
    fn trims_and_accepts_names_up_to_one_hundred_characters() {
        assert_eq!(
            normalize_name("  Budi Santoso  ").as_deref(),
            Ok("Budi Santoso")
        );
        assert!(normalize_name(&"é".repeat(100)).is_ok());
    }

    #[test]
    fn rejects_empty_long_and_control_character_names() {
        for bad in ["", " \t ", "Budi\nSantoso", &"a".repeat(101)] {
            assert_eq!(
                normalize_name(bad).map_err(|error| error.field),
                Err("name")
            );
        }
    }

    #[test]
    fn display_name_uses_its_own_field_name() {
        assert_eq!(
            super::normalize_display_name("  ").map_err(|error| error.field),
            Err("display_name")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_an_email_and_trims_only_ascii_spaces() {
        assert_eq!(
            normalize_email(" Budi@Example.com "),
            Ok("budi@example.com".to_owned())
        );
    }

    #[test]
    fn rejects_invalid_email_values() {
        let long_255 = format!("{}@x.com", "a".repeat(249));
        for bad in [
            "",
            "   ",
            "budi",
            "@x.com",
            "a@",
            "a b@x.com",
            "a@x.com\r\nBcc: b@x.com",
            &long_255,
        ] {
            assert_eq!(
                normalize_email(bad).map_err(|error| error.field),
                Err("email"),
                "{bad:?}"
            );
        }
        assert_eq!(
            normalize_email(&long_255).map_err(|error| error.code),
            Err("too_long")
        );
    }

    #[test]
    fn rust_trim_whitespace_that_postgres_btrim_keeps_is_rejected() {
        for raw in ["\tbudi@example.com", "\u{00a0}budi@example.com"] {
            assert_eq!(raw.trim(), "budi@example.com");
            assert_eq!(raw.trim_matches(' '), raw);
            assert_eq!(
                normalize_email(raw).map_err(|error| error.field),
                Err("email")
            );
        }
    }
}
