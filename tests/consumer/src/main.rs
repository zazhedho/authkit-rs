fn main() {
    let _ = authkit::role::USER;
    let _query = sqlx::query!(
        "SELECT id, note FROM consumer_records WHERE id = $1",
        1_i64
    );
}
