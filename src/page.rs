use crate::field::FieldError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PageRequest {
    page: i64,
    limit: i64,
    offset: i64,
}

impl PageRequest {
    pub(crate) const DEFAULT_LIMIT: i64 = 20;
    pub(crate) const MAX_LIMIT: i64 = 100;

    pub(crate) fn new(page: i64, limit: i64) -> Result<Self, Vec<FieldError>> {
        let mut errors = Vec::new();
        if page < 1 {
            errors.push(FieldError::out_of_range("page", "must be at least 1"));
        }
        if !(1..=Self::MAX_LIMIT).contains(&limit) {
            let rule = format!("must be between 1 and {}", Self::MAX_LIMIT);
            errors.push(FieldError::out_of_range("limit", &rule));
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let offset = (page - 1)
            .checked_mul(limit)
            .ok_or_else(|| vec![FieldError::out_of_range("page", "is too large")])?;
        Ok(Self {
            page,
            limit,
            offset,
        })
    }

    pub(crate) fn page(self) -> i64 {
        self.page
    }

    pub(crate) fn limit(self) -> i64 {
        self.limit
    }

    pub(crate) fn offset(self) -> i64 {
        self.offset
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Page<T> {
    pub(crate) items: Vec<T>,
    pub(crate) total: i64,
    pub(crate) request: PageRequest,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offset_follows_page_and_limit() {
        assert_eq!(PageRequest::new(1, 20).map(PageRequest::offset), Ok(0));
        assert_eq!(PageRequest::new(3, 20).map(PageRequest::offset), Ok(40));
    }

    #[test]
    fn reports_page_and_limit_together() {
        let found = PageRequest::new(0, 101)
            .err()
            .map(|errors| {
                errors
                    .iter()
                    .map(|error| (error.field, error.code))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        assert_eq!(found, [("page", "out_of_range"), ("limit", "out_of_range")]);
    }

    #[test]
    fn limit_bounds() {
        assert!(PageRequest::new(1, 1).is_ok());
        assert!(PageRequest::new(1, 100).is_ok());
        assert_eq!(
            PageRequest::new(1, 0)
                .err()
                .and_then(|errors| errors.first().map(|error| error.field)),
            Some("limit")
        );
    }

    #[test]
    fn rejects_a_page_whose_offset_overflows() {
        assert_eq!(
            PageRequest::new(i64::MAX, 100)
                .err()
                .and_then(|errors| errors.first().map(|error| (error.field, error.code))),
            Some(("page", "out_of_range"))
        );
    }
}
