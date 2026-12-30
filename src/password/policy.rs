use crate::field::FieldError;
use unicode_casefold::UnicodeCaseFold;

pub(crate) const MAX_PASSWORD_BYTES: usize = 72;
const MIN_PASSWORD_CHARS: usize = 8;
const MAX_PASSWORD_CHARS: usize = 64;
const MAX_REPEATED_DIGITS: usize = 2;

pub(crate) fn check(
    field: &'static str,
    password: &str,
    name: &str,
    email: &str,
) -> Result<(), FieldError> {
    if password.is_empty() {
        return Err(FieldError::required(field));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(weak_password(field, "must be no longer than 72 bytes"));
    }

    let length = password.chars().count();
    if length < MIN_PASSWORD_CHARS {
        return Err(weak_password(field, "must be at least 8 characters long"));
    }
    if length > MAX_PASSWORD_CHARS {
        return Err(weak_password(field, "must be at most 64 characters long"));
    }
    if !password
        .chars()
        .any(|character| character.is_ascii_lowercase())
    {
        return Err(weak_password(
            field,
            "must contain at least 1 lowercase letter (a-z)",
        ));
    }
    if !password
        .chars()
        .any(|character| character.is_ascii_uppercase())
    {
        return Err(weak_password(
            field,
            "must contain at least 1 uppercase letter (A-Z)",
        ));
    }
    if !password.chars().any(|character| character.is_ascii_digit()) {
        return Err(weak_password(field, "must contain at least 1 number (0-9)"));
    }
    if !password
        .chars()
        .any(|character| !character.is_ascii_alphanumeric())
    {
        return Err(weak_password(
            field,
            "must contain at least 1 symbol (!@#$%^&*...)",
        ));
    }
    if contains_personal_info(password, name, email) {
        return Err(weak_password(
            field,
            "must not contain personal information",
        ));
    }
    if contains_sequence(password) {
        return Err(weak_password(
            field,
            "must not contain sequential characters",
        ));
    }
    if contains_repeated_digits(password) {
        return Err(weak_password(field, "contains too many repeated digits"));
    }
    Ok(())
}

fn weak_password(field: &'static str, rule: &str) -> FieldError {
    FieldError {
        field,
        code: "weak_password",
        message: format!("{field} {rule}"),
    }
}

fn contains_personal_info(password: &str, name: &str, email: &str) -> bool {
    let password = case_fold(password);
    let name = name.trim();
    if contains_folded(&password, name) {
        return true;
    }
    if name
        .split(|character: char| !character.is_alphabetic() && !character.is_ascii_digit())
        .any(|part| contains_folded(&password, part))
    {
        return true;
    }

    let local = email.split_once('@').map_or(email, |(local, _)| local);
    contains_folded(&password, local)
}

fn contains_folded(password: &str, value: &str) -> bool {
    value.chars().count() >= 3 && password.contains(&case_fold(value))
}

fn case_fold(value: &str) -> String {
    value.case_fold().collect()
}

fn contains_sequence(password: &str) -> bool {
    password
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect::<Vec<_>>()
        .windows(3)
        .any(|window| {
            let [first, second, third] = window else {
                return false;
            };
            let same_kind =
                (first.is_ascii_digit() && second.is_ascii_digit() && third.is_ascii_digit())
                    || (first.is_ascii_lowercase()
                        && second.is_ascii_lowercase()
                        && third.is_ascii_lowercase());
            if !same_kind {
                return false;
            }

            let first = *first as i32;
            let second = *second as i32;
            let third = *third as i32;
            (second == first + 1 && third == second + 1)
                || (second == first - 1 && third == second - 1)
        })
}

fn contains_repeated_digits(password: &str) -> bool {
    let mut previous = None;
    let mut count = 0;
    for character in password.chars() {
        if character.is_ascii_digit() {
            count = if previous == Some(character) {
                count + 1
            } else {
                1
            };
            if count > MAX_REPEATED_DIGITS {
                return true;
            }
        } else {
            count = 0;
        }
        previous = Some(character);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::check;

    #[test]
    fn enforces_password_rules_in_order() {
        assert!(check("password", "Rahasia#79x", "Budi Santoso", "budi@x.com").is_ok());

        let too_long_65 = "a".repeat(65);
        let over_72_bytes = "é".repeat(37);
        for (bad, why) in [
            ("Aa#79xz", "8"),
            (&too_long_65, "64"),
            (&over_72_bytes, "long"),
            ("RAHASIA#79X", "lowercase"),
            ("rahasia#79x", "uppercase"),
            ("Rahasia#xyw", "number"),
            ("Rahasia79xw", "symbol"),
            ("Budi#79xwQ", "personal"),
            ("SANTOSO#79x", "personal"),
            ("Rahasia#123", "sequential"),
            ("Rahcba#79x", "sequential"),
            ("Rahasia#777", "repeated"),
        ] {
            let result = check("password", bad, "Budi Santoso", "budi@x.com");
            assert!(result.is_err(), "{bad}");
            if let Err(error) = result {
                assert_eq!(error.code, "weak_password", "{bad}");
                assert!(error.message.contains(why), "{bad}");
            }
        }
    }

    #[test]
    fn empty_password_is_required() {
        let result = check("password", "", "Budi Santoso", "budi@x.com");
        assert!(result.is_err());
        if let Err(error) = result {
            assert_eq!(error.code, "required");
        }
    }

    #[test]
    fn personal_information_uses_full_unicode_case_folding() {
        let result = check("password", "Strasse#79x", "Straße", "someone@example.com");
        assert!(result.is_err());
        if let Err(error) = result {
            assert_eq!(error.code, "weak_password");
            assert!(error.message.contains("personal"));
        }
    }

    #[test]
    fn sequential_detection_uses_simple_lowercase_mapping() {
        let result = check("password", "İjkA#7yz", "Budi Santoso", "ava@example.com");
        assert!(result.is_err());
        if let Err(error) = result {
            assert!(error.message.contains("sequential"));
        }
    }

    #[test]
    fn name_parts_split_on_non_ascii_digits() {
        let result = check("password", "Budi#79x", "Budi²Santoso", "ava@example.com");
        assert!(result.is_err());
        if let Err(error) = result {
            assert!(error.message.contains("personal"));
        }
    }
}
