use uuid::Uuid;

pub(crate) mod store;

pub const SUPERADMIN: Uuid = Uuid::from_u128(1);
pub const ADMIN: Uuid = Uuid::from_u128(2);
pub const USER: Uuid = Uuid::from_u128(3);
