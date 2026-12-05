//! This crate's operator routes in the OpenAPI document (the server crate merges the crates).

use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(paths(
    crate::principals::me,
    crate::principals::list,
    crate::principals::update,
    crate::principal_disable::disable,
    crate::principal_disable::enable,
    crate::api_keys::list,
    crate::api_keys::create,
    crate::api_keys::revoke,
    crate::admin_apps::list,
    crate::admin_apps::create,
    crate::admin_apps::update,
    crate::admin_groups::list,
    crate::admin_groups::create,
    crate::admin_groups::update,
    crate::admin_groups::remove,
    crate::admin_groups::list_members,
    crate::admin_groups::add_member,
    crate::admin_groups::remove_member,
    crate::admin_grants::list,
    crate::admin_grants::create,
    crate::admin_grants::remove,
    crate::admin_audit::list,
    crate::admin_audit::export,
))]
struct Operator;

/// Operator routes (`/api/v1/*`) served by this crate.
pub fn operator() -> utoipa::openapi::OpenApi {
    Operator::openapi()
}
